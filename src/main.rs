mod pe;

use std::cell::{Cell, OnceCell, RefCell};
use std::error::Error;
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::thread;

const USAGE: &str = "Usage: pe-inspect [options] <file> [<file> ...]

  -a, --all        Show headers, sections, imports, and exports (default)
  -H, --headers    Show image headers
  -s, --sections   Show the section table
  -i, --imports    Show regular and delay-load imports
  -e, --exports    Show exported functions
  -j, --jobs <n>   Set the number of workers (1 runs sequentially)
  -h, --help       Show this help
  -V, --version    Show the program version
  --               End options (allows a path starting with '-')

Report options apply to all files, for example: pe-inspect -s -i app.exe library.dll";
const FILE_LIMIT: u64 = 256 * 1024 * 1024;
const FILE_LIMIT_ERROR: &str = "file too big (max 256 MiB)";
// região pequena lê tudo de uma vez, região grande lê em blocos de 64 KiB.
// os blocos se sobrepõem um pouco pra nenhum nome de import ficar cortado no meio
const REGION_BLOCK_SIZE: usize = 64 * 1024;
const WHOLE_REGION_LIMIT: usize = 256 * 1024;
const REGION_BLOCK_OVERLAP: usize = pe::IMPORT_NAME_READ_SIZE - 1;
const REGION_CACHE_LIMIT: usize =
    FILE_LIMIT as usize + FILE_LIMIT as usize / REGION_BLOCK_SIZE * REGION_BLOCK_OVERLAP;
const REPORT_CHUNK_SIZE: usize = 64 * 1024;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Report {
    headers: bool,
    sections: bool,
    imports: bool,
    exports: bool,
}

impl Report {
    const ALL: Self = Self {
        headers: true,
        sections: true,
        imports: true,
        exports: true,
    };
}

enum Command {
    Inspect {
        paths: Vec<PathBuf>,
        report: Report,
        jobs: Option<NonZeroUsize>,
    },
    Help,
    Version,
}

enum InspectError {
    Input(Box<dyn Error>),
    Partial(String),
    Output(io::Error),
}

impl InspectError {
    fn input(error: impl Into<Box<dyn Error>>) -> Self {
        Self::Input(error.into())
    }
}

fn main() -> ExitCode {
    let command = match parse_args(std::env::args_os().skip(1)) {
        Ok(command) => command,
        Err(error) => {
            eprintln!("pe-inspect: {error}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    run(command)
}

fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<Command, String> {
    let mut report = Report::default();
    let mut paths = Vec::new();
    let mut positional_only = false;
    let mut jobs = None;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let option = if positional_only { None } else { arg.to_str() };
        match option {
            Some("-h" | "--help") => return Ok(Command::Help),
            Some("-V" | "--version") => return Ok(Command::Version),
            Some("-a" | "--all") => report = Report::ALL,
            Some("-H" | "--headers") => report.headers = true,
            Some("-s" | "--sections") => report.sections = true,
            Some("-i" | "--imports") => report.imports = true,
            Some("-e" | "--exports") => report.exports = true,
            Some(flag @ ("-j" | "--jobs")) => {
                jobs = Some(
                    args.next()
                        .and_then(|value| value.to_str()?.parse().ok())
                        .ok_or_else(|| format!("{flag} needs a number greater than 0"))?,
                );
            }
            Some("--") => positional_only = true,
            Some(flag) if flag.starts_with('-') => return Err(format!("unknown option {flag:?}")),
            _ => paths.push(PathBuf::from(arg)),
        }
    }

    if paths.is_empty() {
        return Err("no input file".into());
    }
    if report == Report::default() {
        report = Report::ALL;
    }
    Ok(Command::Inspect {
        paths,
        report,
        jobs,
    })
}

fn run(command: Command) -> ExitCode {
    let mut reports = ReportOutput {
        out: io::BufWriter::new(io::stdout().lock()),
        status: ExitCode::SUCCESS,
        batch: false,
        printed: false,
    };
    let written = match command {
        Command::Help => writeln!(reports.out, "{USAGE}"),
        Command::Version => writeln!(reports.out, "pe-inspect {}", env!("CARGO_PKG_VERSION")),
        Command::Inspect {
            paths,
            report,
            jobs,
        } => {
            reports.batch = paths.len() > 1;
            let jobs = jobs.map_or_else(|| auto_jobs(paths.len(), report), NonZeroUsize::get);
            inspect_paths(&paths, report, jobs.min(paths.len()), &mut reports)
        }
    };
    output_status(written.and_then(|()| reports.out.flush()), reports.status)
}

// thread só vale a pena com bastante arquivo (medi, tá no README).
// import é mais lento de ler, então usa thread com menos arquivos
fn auto_jobs(count: usize, report: Report) -> usize {
    let limit = match (report.imports || report.exports, count) {
        (true, 20..) => 8,
        (true, 8..) | (false, 32..) => 4,
        _ => return 1,
    };
    thread::available_parallelism()
        .map_or(1, NonZeroUsize::get)
        .min(limit)
}

struct ReportOutput<W> {
    out: W,
    status: ExitCode,
    batch: bool,
    printed: bool,
}

impl<W: Write> ReportOutput<W> {
    fn start(&mut self, path: &Path) -> io::Result<()> {
        if self.batch {
            if self.printed {
                writeln!(self.out)?;
            }
            writeln!(self.out, "== {} ==\n", path.display())?;
        }
        self.printed = true;
        Ok(())
    }

    fn input_error(&mut self, path: &Path, error: impl std::fmt::Display) {
        // erro depois do relatório
        let _ = self.out.flush();
        if self.batch {
            eprintln!("pe-inspect: {}: {error}", path.display());
        } else {
            eprintln!("pe-inspect: {error}");
        }
        self.status = ExitCode::FAILURE;
    }

    fn inspect(&mut self, path: &Path, report: Report) -> io::Result<()> {
        match inspect_file(path, report, |image| {
            self.start(path)?;
            print_report(&mut self.out, image, report)
        }) {
            Ok(()) => Ok(()),
            Err(InspectError::Input(error)) => {
                self.input_error(path, error);
                Ok(())
            }
            Err(InspectError::Partial(error)) => {
                self.input_error(path, error);
                Ok(())
            }
            Err(InspectError::Output(error)) => Err(error),
        }
    }

    fn receive(&mut self, path: &Path, receiver: &Receiver<WorkerMessage>) -> io::Result<()> {
        let mut started = false;
        loop {
            let (bytes, finished, partial) = match receiver
                .recv()
                .map_err(|_| io::Error::other("worker thread died"))?
            {
                WorkerMessage::Chunk(bytes) => (bytes, false, None),
                WorkerMessage::Finished(bytes, partial) => (bytes, true, partial),
                WorkerMessage::InputError(error) => {
                    self.input_error(path, error);
                    return Ok(());
                }
            };
            if !started {
                self.start(path)?;
                started = true;
            }
            self.out.write_all(&bytes)?;
            if let Some(error) = partial {
                self.input_error(path, error);
            }
            if finished {
                return Ok(());
            }
        }
    }
}

fn inspect_paths(
    paths: &[PathBuf],
    report: Report,
    jobs: usize,
    output: &mut ReportOutput<impl Write>,
) -> io::Result<()> {
    // arquivo i vai pro worker i % jobs. o worker 0 é a thread principal, os outros
    // mandam a saída por um channel pra imprimir tudo na ordem dos argumentos
    if jobs > 1 {
        let result = thread::scope(|scope| {
            let mut receivers = Vec::with_capacity(jobs - 1);
            for worker in 1..jobs {
                let (sender, receiver) = mpsc::sync_channel(2);
                thread::Builder::new()
                    .spawn_scoped(scope, move || {
                        worker_reports(paths.iter().skip(worker).step_by(jobs), report, &sender);
                    })
                    .ok()?;
                receivers.push(receiver);
            }
            Some(
                paths
                    .iter()
                    .enumerate()
                    .try_for_each(|(index, path)| match index % jobs {
                        0 => output.inspect(path, report),
                        worker => output.receive(path, &receivers[worker - 1]),
                    }),
            )
        });
        if let Some(result) = result {
            return result;
        }
        // não deu pra criar thread, vai um por um mesmo
    }
    paths
        .iter()
        .try_for_each(|path| output.inspect(path, report))
}

enum WorkerMessage {
    Chunk(Vec<u8>),
    Finished(Vec<u8>, Option<String>),
    InputError(String),
}

fn worker_reports<'a>(
    paths: impl Iterator<Item = &'a PathBuf>,
    report: Report,
    sender: &SyncSender<WorkerMessage>,
) {
    for path in paths {
        let mut output = io::BufWriter::with_capacity(REPORT_CHUNK_SIZE, ChannelWriter(sender));
        let result = inspect_file(path, report, |image| {
            print_report(&mut output, image, report)
        });
        let message = match result {
            Ok(()) => WorkerMessage::Finished(pending(output), None),
            Err(InspectError::Partial(error)) => {
                WorkerMessage::Finished(pending(output), Some(error))
            }
            Err(InspectError::Input(error)) => WorkerMessage::InputError(error.to_string()),
            Err(InspectError::Output(_)) => break,
        };
        if sender.send(message).is_err() {
            break;
        }
    }
}

fn pending(output: io::BufWriter<ChannelWriter>) -> Vec<u8> {
    let (_, pending) = output.into_parts();
    pending.expect("worker report writer panicked")
}

struct ChannelWriter<'a>(&'a SyncSender<WorkerMessage>);

impl Write for ChannelWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0
            .send(WorkerMessage::Chunk(bytes.to_vec()))
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn output_status(result: io::Result<()>, status: ExitCode) -> ExitCode {
    match result {
        Ok(()) => status,
        // tipo `pe-inspect ... | more` e a pessoa fecha antes, não é erro
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => status,
        Err(error) => {
            eprintln!("pe-inspect: {error}");
            ExitCode::FAILURE
        }
    }
}

fn inspect_file(
    path: &Path,
    report: Report,
    emit: impl FnOnce(&pe::Image<'_>) -> io::Result<()>,
) -> Result<(), InspectError> {
    let mut file = File::open(path).map_err(InspectError::input)?;
    let size = file.metadata().map_err(InspectError::input)?.len();
    if size > FILE_LIMIT {
        return Err(InspectError::input(FILE_LIMIT_ERROR));
    }
    let (offset, headers) = read_headers(&mut file, size).map_err(InspectError::Input)?;
    let mut image =
        pe::Image::parse_headers(&headers, offset, size).map_err(InspectError::input)?;
    let regions = (report.imports || report.exports)
        .then(|| FileRegions::new(file, image.sections.len() + 1, REGION_CACHE_LIMIT));
    if let Some(regions) = &regions {
        let read = |index, offset, len, within| regions.read(index, offset, len, within);
        if report.imports {
            let _ = image.load_imports(&read);
        }
        if report.exports {
            let _ = image.load_exports(&read);
        }
    }
    let Some(error) = table_errors(&image) else {
        return emit(&image).map_err(InspectError::Output);
    };
    let printable = report.headers
        || report.sections
        || (report.imports && (image.import_error.is_none() || has_delay_imports(&image)))
        || (report.exports && image.export_error.is_none());
    if !printable {
        return Err(InspectError::input(error));
    }
    emit(&image).map_err(InspectError::Output)?;
    Err(InspectError::Partial(error))
}

fn table_errors(image: &pe::Image<'_>) -> Option<String> {
    let errors: Vec<_> = [
        ("imports", image.import_error),
        ("delay-load imports", image.delay_import_error),
        ("exports", image.export_error),
    ]
    .into_iter()
    .filter_map(|(table, error)| Some(format!("{table}: {}", error?)))
    .collect();
    (!errors.is_empty()).then(|| errors.join("; "))
}

fn has_delay_imports(image: &pe::Image<'_>) -> bool {
    image.delay_import_error.is_none() && !image.delay_imports.is_empty()
}

type CachedBlocks = Box<[OnceCell<Vec<u8>>]>;

struct FileRegions<R> {
    reader: RefCell<R>,
    regions: Vec<OnceCell<CachedBlocks>>,
    remaining: Cell<usize>,
}

impl<R: Read + Seek> FileRegions<R> {
    fn new(reader: R, count: usize, budget: usize) -> Self {
        Self {
            reader: RefCell::new(reader),
            regions: (0..count).map(|_| OnceCell::new()).collect(),
            remaining: Cell::new(budget),
        }
    }

    fn read(
        &self,
        index: usize,
        offset: usize,
        len: usize,
        within: usize,
    ) -> Result<&[u8], &'static str> {
        let block_size = if len <= WHOLE_REGION_LIMIT {
            len
        } else {
            REGION_BLOCK_SIZE
        };
        let blocks = self.regions[index].get_or_init(|| {
            (0..len.div_ceil(block_size))
                .map(|_| OnceCell::new())
                .collect()
        });
        let block_index = within / block_size;
        let block = &blocks[block_index];
        let start = block_index * block_size;
        let displacement = within - start;
        if let Some(bytes) = block.get() {
            return Ok(&bytes[displacement..]);
        }
        let len = (len - start).min(block_size + REGION_BLOCK_OVERLAP);
        let remaining = self
            .remaining
            .get()
            .checked_sub(len)
            .ok_or("import data too big")?;
        let mut reader = self.reader.borrow_mut();
        reader
            .seek(SeekFrom::Start((offset + start) as u64))
            .map_err(|_| "failed to read file")?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(len).map_err(|_| "out of memory")?;
        reader
            .by_ref()
            .take(len as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| "failed to read file")?;
        if bytes.len() != len {
            return Err("file is truncated");
        }
        self.remaining.set(remaining);
        Ok(&block.get_or_init(|| bytes)[displacement..])
    }
}

fn read_headers(
    file: &mut (impl Read + Seek),
    size: u64,
) -> Result<(usize, Vec<u8>), Box<dyn Error>> {
    let mut dos = [0; pe::DOS_HEADER_SIZE];
    let dos_len = size.min(dos.len() as u64) as usize;
    file.read_exact(&mut dos[..dos_len])?;
    let offset = pe::pe_offset(&dos[..dos_len])?;
    let available = size.saturating_sub(offset as u64);
    if available < pe::PE_PREFIX_SIZE as u64 {
        return Err("bad PE header offset".into());
    }
    file.seek(SeekFrom::Start(offset as u64))?;
    let mut prefix = [0; pe::PE_PREFIX_SIZE];
    file.read_exact(&mut prefix)?;
    let len = pe::pe_header_len(&prefix)?;
    if len as u64 > available {
        return Err("file is truncated".into());
    }
    let mut headers = vec![0; len];
    headers[..prefix.len()].copy_from_slice(&prefix);
    file.read_exact(&mut headers[prefix.len()..])?;
    Ok((offset, headers))
}

fn print_report(out: &mut impl Write, image: &pe::Image<'_>, report: Report) -> io::Result<()> {
    if report.headers {
        print_headers(out, image)?;
    }
    if report.sections {
        if report.headers {
            writeln!(out)?;
        }
        print_sections(out, &image.sections)?;
    }
    let mut gap = report.headers || report.sections;
    if report.imports {
        if image.import_error.is_none() {
            if gap {
                writeln!(out)?;
            }
            print_imports(out, "Imports", &image.imports)?;
            gap = true;
        }
        if has_delay_imports(image) {
            if gap {
                writeln!(out)?;
            }
            print_imports(out, "Delay-load imports", &image.delay_imports)?;
            gap = true;
        }
    }
    if report.exports && image.export_error.is_none() {
        if gap {
            writeln!(out)?;
        }
        print_exports(out, image)?;
    }
    Ok(())
}

fn print_headers(out: &mut impl Write, image: &pe::Image<'_>) -> io::Result<()> {
    writeln!(out, "Format     {} ({})", image.format.name(), image.kind())?;
    writeln!(
        out,
        "Machine    {} ({:#06x})",
        image.machine_name(),
        image.machine
    )?;
    writeln!(out, "Image base {:#x}", image.image_base)?;
    writeln!(out, "Entry RVA  {:#010x}", image.entry_rva)
}

fn print_sections(out: &mut impl Write, sections: &[pe::Section<'_>]) -> io::Result<()> {
    writeln!(out, "Sections ({})", sections.len())?;
    writeln!(
        out,
        "  {:<12} {:<10} {:<10} {:<10} {:<10} Flags",
        "Name", "RVA", "Virt size", "Raw offset", "Raw size"
    )?;
    for section in sections {
        writeln!(
            out,
            "  {:<12} {:#010x} {:#010x} {:#010x} {:#010x} {}",
            section.name.escape_ascii().to_string(),
            section.rva,
            section.virtual_size,
            section.raw_offset,
            section.raw_size,
            section.permissions(),
        )?;
    }

    Ok(())
}

fn print_imports(out: &mut impl Write, title: &str, imports: &[pe::Dll<'_>]) -> io::Result<()> {
    writeln!(out, "{title} ({})", imports.len())?;
    for dll in imports {
        writeln!(out, "  {}", dll.name.escape_ascii())?;
        for symbol in &dll.symbols {
            match symbol {
                pe::Import::Name(name) => writeln!(out, "    {}", name.escape_ascii())?,
                pe::Import::Ordinal(number) => writeln!(out, "    #{number}")?,
            }
        }
    }
    Ok(())
}

fn print_exports(out: &mut impl Write, image: &pe::Image<'_>) -> io::Result<()> {
    writeln!(out, "Exports ({})", image.exports.len())?;
    if image.exports.is_empty() {
        return Ok(());
    }
    if !image.export_name.is_empty() {
        writeln!(out, "  {}", image.export_name.escape_ascii())?;
    }
    writeln!(out, "    {:<8} {:<10} Name", "Ordinal", "RVA")?;
    for export in &image.exports {
        write!(out, "    {:<8} ", export.ordinal)?;
        match export.forward {
            Some(_) => write!(out, "{:<10}", "")?,
            None => write!(out, "{:#010x}", export.rva)?,
        }
        if let Some(name) = export.name {
            write!(out, " {}", name.escape_ascii())?;
        }
        if let Some(forward) = export.forward {
            write!(out, " -> {}", forward.escape_ascii())?;
        }
        writeln!(out)?;
    }
    Ok(())
}
