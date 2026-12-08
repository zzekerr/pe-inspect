// offsets e tamanhos tirados da doc do formato PE:
// https://learn.microsoft.com/en-us/windows/win32/debug/pe-format
const COFF_HEADER_SIZE: usize = 20;
const SECTION_HEADER_SIZE: usize = 40;
pub const DOS_HEADER_SIZE: usize = 0x40;
pub const PE_PREFIX_SIZE: usize = 4 + COFF_HEADER_SIZE;
const IMPORT_DESCRIPTOR_SIZE: usize = 20;
const DELAY_DESCRIPTOR_SIZE: usize = 32;
const EXPORT_DIRECTORY_SIZE: usize = 40;
const EXPORT_DIRECTORY: usize = 0;
const IMPORT_DIRECTORY: usize = 1;
const DELAY_IMPORT_DIRECTORY: usize = 13;
// o loader do windows não aceita mais que 96 seções
const MAX_SECTIONS: usize = 96;
// limites pra um arquivo zoado não deixar o programa em loop ou comendo memória
const MAX_DLLS: usize = 4096;
const MAX_SYMBOLS: usize = 65_536;
const MAX_NAME_LEN: usize = 4096;
// 2 bytes do hint + o nome + o \0 no final
pub const IMPORT_NAME_READ_SIZE: usize = MAX_NAME_LEN + 3;

type ParseResult<T> = Result<T, &'static str>;
type ReadRegion<'a> = dyn Fn(usize, usize, usize, usize) -> ParseResult<&'a [u8]> + 'a;

struct RegionBytes<'a> {
    bytes: &'a [u8],
    remaining: usize,
}

struct RvaReader<'layout, 'data> {
    sections: &'layout [Section<'data>],
    header_size: usize,
    read: &'layout ReadRegion<'data>,
    start: u32,
    window: RegionBytes<'data>,
}

impl<'layout, 'data> RvaReader<'layout, 'data> {
    fn new(
        sections: &'layout [Section<'data>],
        header_size: usize,
        read: &'layout ReadRegion<'data>,
    ) -> Self {
        Self {
            sections,
            header_size,
            read,
            start: 0,
            window: RegionBytes {
                bytes: &[],
                remaining: 0,
            },
        }
    }

    fn u16_at(&mut self, rva: u32) -> ParseResult<u16> {
        u16_at(self.data_at(rva, 2)?.bytes, 0)
    }

    fn u32_at(&mut self, rva: u32) -> ParseResult<u32> {
        u32_at(self.data_at(rva, 4)?.bytes, 0)
    }

    fn name_at(&mut self, rva: u32) -> ParseResult<&'data [u8]> {
        c_string(self.data_at(rva, MAX_NAME_LEN + 1)?.bytes)
    }

    // pega um RVA e acha onde ele tá no arquivo
    // offset no arquivo = section.raw_offset + (rva - section.rva)
    fn data_at(&mut self, rva: u32, len: usize) -> ParseResult<RegionBytes<'data>> {
        // quase sempre a leitura vem logo depois da anterior,
        // então tenta reaproveitar o último pedaço
        if let Some(offset) = rva.checked_sub(self.start) {
            let offset = offset as usize;
            if offset < self.window.bytes.len() {
                let remaining = self.window.remaining - offset;
                let bytes = &self.window.bytes[offset..];
                if bytes.len() >= len.min(remaining) {
                    return Ok(RegionBytes { bytes, remaining });
                }
            }
        }

        // RVA menor que SizeOfHeaders cai dentro dos próprios headers (index 0)
        let (index, start, offset, size) = if (rva as usize) < self.header_size {
            (0, 0, 0, self.header_size)
        } else {
            let end = self.sections.partition_point(|section| section.rva <= rva);
            let (index, section) = self.sections[..end]
                .iter()
                .enumerate()
                .rev()
                .find(|(_, section)| section.mapped_size() != 0)
                .ok_or("RVA is not inside any section")?;
            let displacement = rva - section.rva;
            if displacement >= section.mapped_size() {
                return Err("RVA is not inside any section");
            }
            // tá dentro da seção na memória, mas depois do que realmente tá salvo no arquivo
            if displacement >= section.raw_size {
                return Err("RVA points past the section data");
            }
            (
                index + 1,
                section.rva,
                section.raw_offset as usize,
                section.raw_size as usize,
            )
        };
        let within = (rva - start) as usize;
        let remaining = size - within;
        let bytes = (self.read)(index, offset, size, within)?;
        if bytes.len() < len.min(remaining) {
            return Err("file is truncated");
        }
        self.start = rva;
        self.window = RegionBytes { bytes, remaining };
        Ok(RegionBytes { bytes, remaining })
    }
}

pub fn pe_offset(dos: &[u8]) -> ParseResult<usize> {
    if !dos.starts_with(b"MZ") {
        return Err("not a PE file (no MZ header)");
    }
    // e_lfanew: onde começa a assinatura "PE\0\0"
    let offset = u32_at(dos, 0x3c)? as usize;
    if offset < DOS_HEADER_SIZE {
        return Err("bad PE header offset");
    }
    Ok(offset)
}

fn coff_layout(pe: &[u8]) -> ParseResult<(&[u8], usize, usize)> {
    let coff = pe
        .strip_prefix(b"PE\0\0")
        .ok_or("not a PE file (no PE signature)")?;
    let section_count = u16_at(coff, 2)? as usize;
    if section_count > MAX_SECTIONS {
        return Err("too many sections");
    }
    Ok((coff, section_count, u16_at(coff, 16)? as usize))
}

pub fn pe_header_len(prefix: &[u8]) -> ParseResult<usize> {
    let (_, sections, optional_size) = coff_layout(prefix)?;
    Ok(PE_PREFIX_SIZE + optional_size + sections * SECTION_HEADER_SIZE)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Pe32,
    Pe32Plus,
}

impl Format {
    pub fn name(self) -> &'static str {
        match self {
            Format::Pe32 => "PE32",
            Format::Pe32Plus => "PE32+",
        }
    }

    // no PE32+ o ImageBase é 64 bits e não tem BaseOfData, aí tudo depois
    // disso anda pra frente (os data directories começam 16 bytes depois)
    fn directory_offset(self) -> usize {
        match self {
            Format::Pe32 => 96,
            Format::Pe32Plus => 112,
        }
    }

    fn thunk_size(self) -> usize {
        match self {
            Format::Pe32 => 4,
            Format::Pe32Plus => 8,
        }
    }
}

#[derive(Debug)]
pub struct Section<'a> {
    pub name: &'a [u8],
    pub rva: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
    flags: u32,
}

impl Section<'_> {
    pub fn permissions(&self) -> &'static str {
        // os 3 bits de cima do Characteristics: 29 = execução, 30 = leitura, 31 = escrita
        const FLAGS: [&str; 8] = ["---", "--X", "R--", "R-X", "-W-", "-WX", "RW-", "RWX"];
        FLAGS[(self.flags >> 29) as usize]
    }

    fn mapped_size(&self) -> u32 {
        self.virtual_size.max(self.raw_size)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Import<'a> {
    Name(&'a [u8]),
    Ordinal(u16),
}

#[derive(Debug)]
pub struct Dll<'a> {
    pub name: &'a [u8],
    pub symbols: Vec<Import<'a>>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Export<'a> {
    pub ordinal: u32,
    pub rva: u32,
    pub name: Option<&'a [u8]>,
    pub forward: Option<&'a [u8]>,
}

#[derive(Debug)]
pub struct Image<'a> {
    pub format: Format,
    pub machine: u16,
    pub image_base: u64,
    pub entry_rva: u32,
    pub sections: Vec<Section<'a>>,
    pub imports: Vec<Dll<'a>>,
    pub delay_imports: Vec<Dll<'a>>,
    pub import_error: Option<&'static str>,
    pub delay_import_error: Option<&'static str>,
    pub export_name: &'a [u8],
    pub exports: Vec<Export<'a>>,
    pub export_error: Option<&'static str>,
    characteristics: u16,
    header_size: usize,
    directories: &'a [[u8; 8]],
}

impl<'a> Image<'a> {
    #[cfg(test)]
    pub fn parse(bytes: &'a [u8], include_imports: bool) -> ParseResult<Self> {
        let offset = pe_offset(bytes)?;
        let pe = bytes.get(offset..).ok_or("bad PE header offset")?;
        let mut image = Self::parse_headers(pe, offset, bytes.len() as u64)?;
        if include_imports {
            let read = |_, offset, size, within| span(bytes, offset + within, size - within);
            image.load_imports(&read)?;
            image.load_exports(&read)?;
        }
        Ok(image)
    }

    pub fn parse_headers(pe: &'a [u8], offset: usize, file_len: u64) -> ParseResult<Self> {
        let (coff, section_count, optional_size) = coff_layout(pe)?;
        let optional = span(coff, COFF_HEADER_SIZE, optional_size)?;
        let format = match u16_at(optional, 0)? {
            0x10b => Format::Pe32,
            0x20b => Format::Pe32Plus,
            _ => return Err("unsupported PE format"),
        };
        let directory_offset = format.directory_offset();
        let directory_count = u32_at(optional, directory_offset - 4)? as usize;
        if directory_count > (optional.len() - directory_offset) / 8 {
            return Err("bad data directory count");
        }

        // SizeOfHeaders
        let header_size = u32_at(optional, 60)? as usize;
        if header_size as u64 > file_len {
            return Err("headers are bigger than the file");
        }
        let section_table_offset = COFF_HEADER_SIZE + optional_size;
        let table_len = section_count * SECTION_HEADER_SIZE;
        let header_space = header_size
            .checked_sub(offset)
            .and_then(|size| size.checked_sub(4))
            .ok_or("bad SizeOfHeaders")?;
        if section_table_offset + table_len > header_space {
            return Err("file is truncated");
        }
        let table = span(coff, section_table_offset, table_len)?;
        let sections = read_sections(table, header_size, file_len)?;
        let directories = &optional[directory_offset..][..directory_count * 8];
        let (directories, _) = directories.as_chunks::<8>();
        Ok(Self {
            format,
            machine: u16_at(coff, 0)?,
            image_base: match format {
                Format::Pe32 => u32_at(optional, 28)?.into(),
                Format::Pe32Plus => u64_at(optional, 24)?,
            },
            entry_rva: u32_at(optional, 16)?,
            characteristics: u16_at(coff, 18)?,
            header_size,
            directories,
            sections,
            imports: Vec::new(),
            delay_imports: Vec::new(),
            import_error: None,
            delay_import_error: None,
            export_name: &[],
            exports: Vec::new(),
            export_error: None,
        })
    }

    pub fn load_imports(&mut self, read: &ReadRegion<'a>) -> ParseResult<()> {
        let mut rvas = RvaReader::new(&self.sections, self.header_size, read);
        let mut remaining = MAX_SYMBOLS;
        if let Some(entry) = self.directories.get(IMPORT_DIRECTORY) {
            match self.read_imports(
                &mut rvas,
                u32_at(entry, 0)?,
                u32_at(entry, 4)?,
                &mut remaining,
            ) {
                Ok(imports) => self.imports = imports,
                Err(error) => self.import_error = Some(error),
            }
        }
        if let Some(entry) = self.directories.get(DELAY_IMPORT_DIRECTORY) {
            match self.read_delay_imports(
                &mut rvas,
                u32_at(entry, 0)?,
                u32_at(entry, 4)?,
                &mut remaining,
            ) {
                Ok(imports) => self.delay_imports = imports,
                Err(error) => self.delay_import_error = Some(error),
            }
        }
        match self.import_error.or(self.delay_import_error) {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    pub fn load_exports(&mut self, read: &ReadRegion<'a>) -> ParseResult<()> {
        let Some(entry) = self.directories.get(EXPORT_DIRECTORY) else {
            return Ok(());
        };
        let mut rvas = RvaReader::new(&self.sections, self.header_size, read);
        match read_exports(&mut rvas, u32_at(entry, 0)?, u32_at(entry, 4)?) {
            Ok((name, exports)) => {
                self.export_name = name;
                self.exports = exports;
                Ok(())
            }
            Err(error) => {
                self.export_error = Some(error);
                Err(error)
            }
        }
    }

    pub fn kind(&self) -> &'static str {
        // IMAGE_FILE_DLL
        if self.characteristics & 0x2000 != 0 {
            "DLL"
        } else {
            "image"
        }
    }

    pub fn machine_name(&self) -> &'static str {
        match self.machine {
            0x014c => "x86",
            0x01c4 => "ARM",
            0x8664 => "x64",
            0xaa64 => "ARM64",
            0xa641 => "ARM64EC",
            0xa64e => "ARM64X",
            _ => "unknown",
        }
    }

    fn read_imports(
        &self,
        rvas: &mut RvaReader<'_, 'a>,
        rva: u32,
        size: u32,
        remaining: &mut usize,
    ) -> ParseResult<Vec<Dll<'a>>> {
        if rva == 0 && size == 0 {
            return Ok(Vec::new());
        }
        if rva == 0 || size < IMPORT_DESCRIPTOR_SIZE as u32 {
            return Err("bad import table");
        }
        if (size as usize) > rvas.data_at(rva, IMPORT_DESCRIPTOR_SIZE)?.remaining {
            return Err("bad import table");
        }
        let mut imports = Vec::new();
        for offset in (0..=(size as usize - IMPORT_DESCRIPTOR_SIZE)).step_by(IMPORT_DESCRIPTOR_SIZE)
        {
            let descriptor = &rvas
                .data_at(rva + offset as u32, IMPORT_DESCRIPTOR_SIZE)?
                .bytes[..IMPORT_DESCRIPTOR_SIZE];
            if descriptor.iter().all(|&byte| byte == 0) {
                return Ok(imports);
            }
            if imports.len() == MAX_DLLS {
                return Err("too many imports");
            }
            let lookup_rva = u32_at(descriptor, 0)?;
            let name_rva = u32_at(descriptor, 12)?;
            let address_rva = u32_at(descriptor, 16)?;
            if name_rva == 0 || address_rva == 0 {
                return Err("bad import table");
            }
            let name = c_string(rvas.data_at(name_rva, MAX_NAME_LEN + 1)?.bytes)?;
            // tem linker que deixa a lookup table (OriginalFirstThunk) zerada,
            // aí usa a IAT que antes do binding tem a mesma coisa
            let table_rva = if lookup_rva == 0 {
                address_rva
            } else {
                lookup_rva
            };
            let symbols = self.read_symbols(rvas, table_rva, 0, remaining)?;
            imports.push(Dll { name, symbols });
        }
        Err("import table never ends")
    }

    fn read_delay_imports(
        &self,
        rvas: &mut RvaReader<'_, 'a>,
        rva: u32,
        size: u32,
        remaining: &mut usize,
    ) -> ParseResult<Vec<Dll<'a>>> {
        if rva == 0 && size == 0 {
            return Ok(Vec::new());
        }
        if rva == 0 || size < DELAY_DESCRIPTOR_SIZE as u32 {
            return Err("bad delay import table");
        }
        if (size as usize) > rvas.data_at(rva, DELAY_DESCRIPTOR_SIZE)?.remaining {
            return Err("bad delay import table");
        }
        let mut imports = Vec::new();
        for offset in (0..=(size as usize - DELAY_DESCRIPTOR_SIZE)).step_by(DELAY_DESCRIPTOR_SIZE) {
            let descriptor = &rvas
                .data_at(rva + offset as u32, DELAY_DESCRIPTOR_SIZE)?
                .bytes[..DELAY_DESCRIPTOR_SIZE];
            if descriptor.iter().all(|&byte| byte == 0) {
                return Ok(imports);
            }
            if self.imports.len() + imports.len() == MAX_DLLS {
                return Err("too many imports");
            }
            // attribute 1 = os campos são RVA. exe antigo (estilo VC6, attribute 0)
            // guarda o endereço completo, então tem que tirar a image base
            let base = match u32_at(descriptor, 0)? {
                1 => 0,
                0 if self.format == Format::Pe32 => self.image_base,
                _ => return Err("bad delay import table"),
            };
            let decode_address = |offset| -> ParseResult<u32> {
                u64::from(u32_at(descriptor, offset)?)
                    .checked_sub(base)
                    .filter(|&rva| rva != 0)
                    .and_then(|rva| u32::try_from(rva).ok())
                    .ok_or("bad delay import table")
            };
            let name = c_string(rvas.data_at(decode_address(4)?, MAX_NAME_LEN + 1)?.bytes)?;
            let table_rva = decode_address(16)?;
            let symbols = self.read_symbols(rvas, table_rva, base, remaining)?;
            imports.push(Dll { name, symbols });
        }
        Err("delay import table never ends")
    }

    fn read_symbols(
        &self,
        rvas: &mut RvaReader<'_, 'a>,
        mut rva: u32,
        name_base: u64,
        remaining: &mut usize,
    ) -> ParseResult<Vec<Import<'a>>> {
        let entry_size = self.format.thunk_size();
        // bit mais alto ligado = import por ordinal, senão é um RVA pro hint/nome
        let ordinal_bit = 1_u64 << (entry_size * 8 - 1);
        let mut symbols = Vec::new();
        loop {
            let window = rvas.data_at(rva, entry_size)?;
            let entries = window.bytes.chunks_exact(entry_size);
            let advance = entries.len() * entry_size;
            for entry in entries {
                let value = match self.format {
                    Format::Pe32 => u32_at(entry, 0)?.into(),
                    Format::Pe32Plus => u64_at(entry, 0)?,
                };
                if value == 0 {
                    return Ok(symbols);
                }
                *remaining = remaining.checked_sub(1).ok_or("too many imports")?;
                let symbol = if value & ordinal_bit != 0 {
                    let ordinal =
                        u16::try_from(value & !ordinal_bit).map_err(|_| "bad import ordinal")?;
                    Import::Ordinal(ordinal)
                } else {
                    let name_rva = value
                        .checked_sub(name_base)
                        .filter(|rva| (1..=0x7fff_ffff).contains(rva))
                        .ok_or("bad import name")?;
                    let hint_name = rvas.data_at(name_rva as u32, IMPORT_NAME_READ_SIZE)?;
                    Import::Name(c_string(
                        hint_name.bytes.get(2..).ok_or("file is truncated")?,
                    )?)
                };
                symbols.push(symbol);
            }
            if window.remaining - advance < entry_size {
                break;
            }
            rva += advance as u32;
        }
        Err("import table never ends")
    }
}

fn read_exports<'a>(
    rvas: &mut RvaReader<'_, 'a>,
    rva: u32,
    size: u32,
) -> ParseResult<(&'a [u8], Vec<Export<'a>>)> {
    if rva == 0 && size == 0 {
        return Ok((&[], Vec::new()));
    }
    if rva == 0 || size < EXPORT_DIRECTORY_SIZE as u32 {
        return Err("bad export table");
    }
    let directory = rvas
        .data_at(rva, EXPORT_DIRECTORY_SIZE)?
        .bytes
        .get(..EXPORT_DIRECTORY_SIZE)
        .ok_or("file is truncated")?;
    let name_rva = u32_at(directory, 12)?;
    let base = u32_at(directory, 16)?;
    let function_count = u32_at(directory, 20)? as usize;
    let name_count = u32_at(directory, 24)? as usize;
    let functions = u32_at(directory, 28)?;
    let names = u32_at(directory, 32)?;
    let ordinals = u32_at(directory, 36)?;
    // ordinal é 16 bits, então mais que isso é lixo
    if function_count > MAX_SYMBOLS {
        return Err("too many exports");
    }
    if name_count > function_count {
        return Err("bad export table");
    }
    let entry = |table: u32, index: usize, size: usize| {
        table
            .checked_add((index * size) as u32)
            .ok_or("bad export table")
    };

    let name = if name_rva == 0 {
        &[][..]
    } else {
        rvas.name_at(name_rva)?
    };
    let mut symbol_names = vec![None; function_count];
    for index in 0..name_count {
        let ordinal = rvas.u16_at(entry(ordinals, index, 2)?)? as usize;
        let name_rva = rvas.u32_at(entry(names, index, 4)?)?;
        let slot = symbol_names.get_mut(ordinal).ok_or("bad export table")?;
        *slot = Some(rvas.name_at(name_rva)?);
    }

    let end = u64::from(rva) + u64::from(size);
    let mut exports = Vec::new();
    for (index, name) in symbol_names.into_iter().enumerate() {
        let target = rvas.u32_at(entry(functions, index, 4)?)?;
        if target == 0 {
            continue;
        }
        let forward = if (u64::from(rva)..end).contains(&u64::from(target)) {
            Some(rvas.name_at(target)?)
        } else {
            None
        };
        exports.push(Export {
            ordinal: base.checked_add(index as u32).ok_or("bad export table")?,
            rva: target,
            name,
            forward,
        });
    }
    Ok((name, exports))
}

fn read_sections<'a>(
    table: &'a [u8],
    header_size: usize,
    file_len: u64,
) -> ParseResult<Vec<Section<'a>>> {
    let (rows, _) = table.as_chunks::<SECTION_HEADER_SIZE>();
    let mut sections = Vec::with_capacity(rows.len());
    for row in rows {
        let name = row[..8].split(|&byte| byte == 0).next().unwrap_or_default();
        let raw_size = u32_at(row, 16)?;
        let raw_offset = u32_at(row, 20)?;
        let raw_end = u64::from(raw_offset) + u64::from(raw_size);
        if raw_size != 0 && raw_end > file_len {
            return Err("section goes past the end of the file");
        }
        sections.push(Section {
            name,
            rva: u32_at(row, 12)?,
            virtual_size: u32_at(row, 8)?,
            raw_offset,
            raw_size,
            flags: u32_at(row, 36)?,
        });
    }
    // ordena pra dar pra fazer busca binária por RVA no data_at
    sections.sort_by_key(|section| section.rva);
    let mut end = header_size as u64;
    for section in sections.iter().filter(|section| section.mapped_size() != 0) {
        if u64::from(section.rva) < end {
            return Err("sections overlap");
        }
        end = u64::from(section.rva) + u64::from(section.mapped_size());
        if end > (1_u64 << 32) {
            return Err("section is too big");
        }
    }
    Ok(sections)
}

fn c_string(bytes: &[u8]) -> ParseResult<&[u8]> {
    let length = bytes
        .iter()
        .take(MAX_NAME_LEN + 1)
        .position(|&byte| byte == 0)
        .ok_or("name too long")?;
    if length == 0 {
        return Err("empty name");
    }
    Ok(&bytes[..length])
}

fn span(bytes: &[u8], offset: usize, size: usize) -> ParseResult<&[u8]> {
    bytes
        .get(offset..)
        .and_then(|tail| tail.get(..size))
        .ok_or("file is truncated")
}

fn u16_at(bytes: &[u8], offset: usize) -> ParseResult<u16> {
    Ok(u16::from_le_bytes(array_at(bytes, offset)?))
}

fn u32_at(bytes: &[u8], offset: usize) -> ParseResult<u32> {
    Ok(u32::from_le_bytes(array_at(bytes, offset)?))
}

fn u64_at(bytes: &[u8], offset: usize) -> ParseResult<u64> {
    Ok(u64::from_le_bytes(array_at(bytes, offset)?))
}

fn array_at<const N: usize>(bytes: &[u8], offset: usize) -> ParseResult<[u8; N]> {
    bytes
        .get(offset..)
        .and_then(|tail| tail.first_chunk::<N>())
        .copied()
        .ok_or("file is truncated")
}

#[cfg(test)]
mod tests;
