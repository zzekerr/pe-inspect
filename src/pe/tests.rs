use super::{
    Export, Format, Image, Import, RegionBytes, RvaReader, Section, DELAY_IMPORT_DIRECTORY,
};
use std::cell::Cell;
use std::io::Cursor;

const PE: usize = 0x80;
const OPTIONAL: usize = PE + 24;
const RAW: usize = 0x200;
const RVA: u32 = 0x1000;

fn image_bytes(format: Format) -> Vec<u8> {
    let mut bytes = vec![0; RAW + 0x200];
    bytes[..2].copy_from_slice(b"MZ");
    put(&mut bytes, 0x3c, (PE as u32).to_le_bytes());
    put(&mut bytes, PE, *b"PE\0\0");
    let dir = format.directory_offset();
    let directory_count = DELAY_IMPORT_DIRECTORY + 1;
    let optional_size = dir + directory_count * 8;
    let (magic, machine, ordinal_flag) = match format {
        Format::Pe32 => (0x10b_u16, 0x014c_u16, 1_u64 << 31),
        Format::Pe32Plus => (0x20b, 0x8664, 1_u64 << 63),
    };
    put(&mut bytes, PE + 4, machine.to_le_bytes());
    put(&mut bytes, PE + 6, 1_u16.to_le_bytes());
    put(&mut bytes, PE + 20, (optional_size as u16).to_le_bytes());
    put(&mut bytes, PE + 22, 0x0002_u16.to_le_bytes());
    put(&mut bytes, OPTIONAL, magic.to_le_bytes());
    put(&mut bytes, OPTIONAL + 16, RVA.to_le_bytes());
    match format {
        Format::Pe32 => put(&mut bytes, OPTIONAL + 28, 0x0040_0000_u32.to_le_bytes()),
        Format::Pe32Plus => put(
            &mut bytes,
            OPTIONAL + 24,
            0x0001_4000_0000_u64.to_le_bytes(),
        ),
    }
    put(&mut bytes, OPTIONAL + 60, (RAW as u32).to_le_bytes());
    put(
        &mut bytes,
        OPTIONAL + dir - 4,
        (directory_count as u32).to_le_bytes(),
    );
    put(&mut bytes, OPTIONAL + dir + 8, RVA.to_le_bytes());
    put(&mut bytes, OPTIONAL + dir + 12, 40_u32.to_le_bytes());

    let section = OPTIONAL + optional_size;
    put(&mut bytes, section, *b".idata\0\0");
    put(&mut bytes, section + 8, 0x300_u32.to_le_bytes());
    put(&mut bytes, section + 12, RVA.to_le_bytes());
    put(&mut bytes, section + 16, 0x200_u32.to_le_bytes());
    put(&mut bytes, section + 20, (RAW as u32).to_le_bytes());
    put(&mut bytes, section + 36, 0xc000_0040_u32.to_le_bytes());

    put(&mut bytes, RAW, (RVA + 0x40).to_le_bytes());
    put(&mut bytes, RAW + 12, (RVA + 0x80).to_le_bytes());
    put(&mut bytes, RAW + 16, (RVA + 0x60).to_le_bytes());
    put(&mut bytes, RAW + 0x80, *b"KERNEL32.dll\0");
    put(&mut bytes, RAW + 0xa2, *b"GetCurrentProcessId\0");

    for offset in [RAW + 0x40, RAW + 0x60] {
        match format {
            Format::Pe32 => {
                put(&mut bytes, offset, (RVA + 0xa0).to_le_bytes());
                put(
                    &mut bytes,
                    offset + 4,
                    ((ordinal_flag | 17) as u32).to_le_bytes(),
                );
            }
            Format::Pe32Plus => {
                put(&mut bytes, offset, u64::from(RVA + 0xa0).to_le_bytes());
                put(&mut bytes, offset + 8, (ordinal_flag | 17).to_le_bytes());
            }
        }
    }
    bytes
}

fn put<const N: usize>(bytes: &mut [u8], offset: usize, field: [u8; N]) {
    bytes[offset..offset + N].copy_from_slice(&field);
}

fn with_delay_imports(format: Format, legacy: bool) -> Vec<u8> {
    let mut bytes = image_bytes(format);
    let entry = OPTIONAL + format.directory_offset() + DELAY_IMPORT_DIRECTORY * 8;
    let base = if legacy { 0x0040_0000 } else { 0 };
    let address = |offset: u32| base + RVA + offset;
    let descriptor = RAW + 0xc0;
    let table = RAW + 0x110;
    put(&mut bytes, entry, (RVA + 0xc0).to_le_bytes());
    put(&mut bytes, entry + 4, 64_u32.to_le_bytes());
    put(&mut bytes, descriptor, u32::from(!legacy).to_le_bytes());
    put(&mut bytes, descriptor + 4, address(0x160).to_le_bytes());
    put(&mut bytes, descriptor + 12, address(0x130).to_le_bytes());
    put(&mut bytes, descriptor + 16, address(0x110).to_le_bytes());
    put(&mut bytes, RAW + 0x160, *b"USER32.dll\0");
    put(&mut bytes, RAW + 0x182, *b"MessageBoxW\0");
    match format {
        Format::Pe32 => {
            put(&mut bytes, table, address(0x180).to_le_bytes());
            put(&mut bytes, table + 4, 0x8000_0017_u32.to_le_bytes());
        }
        Format::Pe32Plus => {
            put(&mut bytes, table, u64::from(address(0x180)).to_le_bytes());
            put(
                &mut bytes,
                table + 8,
                0x8000_0000_0000_0017_u64.to_le_bytes(),
            );
        }
    }
    bytes
}

#[test]
fn delay_imports() {
    for (format, legacy) in [
        (Format::Pe32, false),
        (Format::Pe32, true),
        (Format::Pe32Plus, false),
    ] {
        let bytes = with_delay_imports(format, legacy);
        let image = Image::parse(&bytes, true).unwrap();
        assert_eq!(image.imports[0].name, b"KERNEL32.dll");
        assert_eq!(image.delay_imports[0].name, b"USER32.dll");
        assert_eq!(
            image.delay_imports[0].symbols,
            [Import::Name(b"MessageBoxW"), Import::Ordinal(23)]
        );
    }
}

#[test]
fn delay_imports_need_terminator() {
    let format = Format::Pe32Plus;
    let mut bytes = with_delay_imports(format, false);
    let entry = OPTIONAL + format.directory_offset() + DELAY_IMPORT_DIRECTORY * 8;
    put(&mut bytes, entry + 4, 32_u32.to_le_bytes());
    assert!(Image::parse(&bytes, false)
        .unwrap()
        .delay_imports
        .is_empty());
    assert_eq!(
        Image::parse(&bytes, true).unwrap_err(),
        "delay import table never ends"
    );
}

#[test]
fn reads_pe32_and_pe32_plus() {
    for format in [Format::Pe32, Format::Pe32Plus] {
        let bytes = image_bytes(format);
        let image = Image::parse(&bytes, true).unwrap();
        assert_eq!(image.format, format);
        assert_eq!(image.entry_rva, RVA);
        assert_eq!(image.sections[0].name, b".idata");
        assert_eq!(image.sections[0].permissions(), "RW-");
        assert_eq!(image.imports[0].name, b"KERNEL32.dll");
        assert_eq!(
            image.imports[0].symbols,
            [Import::Name(b"GetCurrentProcessId"), Import::Ordinal(17)]
        );
    }
}

#[test]
fn reads_only_headers() {
    let bytes = with_delay_imports(Format::Pe32Plus, false);
    let full = Image::parse(&bytes, true).unwrap();
    let mut reader = Cursor::new(bytes.as_slice());
    let (offset, headers) = crate::read_headers(&mut reader, bytes.len() as u64).unwrap();
    assert_eq!(reader.position(), (offset + headers.len()) as u64);
    assert!(reader.position() < RAW as u64);

    let image = Image::parse_headers(&headers, offset, bytes.len() as u64).unwrap();
    assert_eq!(image.sections[0].raw_offset, full.sections[0].raw_offset);
    assert!(image.imports.is_empty() && image.delay_imports.is_empty());
    assert_eq!(
        Image::parse_headers(&headers, offset, bytes.len() as u64 - 1).unwrap_err(),
        "section goes past the end of the file"
    );
}

#[test]
fn section_buffer_reuse() {
    let mut bytes = with_delay_imports(Format::Pe32Plus, false);
    let section_len = 0x200;
    bytes.resize(bytes.len() + 0x1000, 0);
    let file_len = bytes.len() as u64;
    let mut reader = Cursor::new(bytes.as_slice());
    let (offset, headers) = crate::read_headers(&mut reader, file_len).unwrap();
    let mut image = Image::parse_headers(&headers, offset, file_len).unwrap();

    let cache = crate::FileRegions::new(reader, image.sections.len() + 1, section_len);
    image
        .load_imports(&|index, offset, size, within| cache.read(index, offset, size, within))
        .unwrap();
    assert_eq!(image.imports[0].name, b"KERNEL32.dll");
    assert_eq!(image.delay_imports[0].name, b"USER32.dll");
    assert_eq!(cache.remaining.get(), 0);
    assert!(cache.regions[0].get().is_none());
    assert_eq!(cache.reader.borrow().position(), (RAW + section_len) as u64);
    assert_eq!(cache.read(0, 0, 1, 0).unwrap_err(), "import data too big");
}

#[test]
fn rva_reader_window() {
    let bytes: Vec<_> = (0..64).collect();
    let sections = [
        Section {
            name: b".idata",
            rva: RVA,
            virtual_size: 32,
            raw_offset: 16,
            raw_size: 16,
            flags: 0,
        },
        Section {
            name: b".empty",
            rva: RVA + 8,
            virtual_size: 0,
            raw_offset: 0,
            raw_size: 0,
            flags: 0,
        },
        Section {
            name: b".rdata",
            rva: RVA + 64,
            virtual_size: 32,
            raw_offset: 32,
            raw_size: 32,
            flags: 0,
        },
    ];
    let reads = Cell::new(0);
    let read = |_, offset, size, within| {
        reads.set(reads.get() + 1);
        Ok(&bytes[offset + within..offset + size])
    };
    let mut rvas = RvaReader {
        sections: &sections,
        header_size: 16,
        read: &read,
        start: 0,
        window: RegionBytes {
            bytes: &[],
            remaining: 0,
        },
    };
    let mut read = |rva| rvas.data_at(rva, 1).map(|data| data.bytes);

    assert_eq!(read(RVA + 8), Ok(&bytes[24..32]));
    assert_eq!(read(RVA + 15), Ok(&bytes[31..32]));
    assert_eq!(reads.get(), 1);
    assert_eq!(read(RVA + 16), Err("RVA points past the section data"));
    assert_eq!(read(RVA + 32), Err("RVA is not inside any section"));
    assert_eq!(read(RVA + 64), Ok(&bytes[32..64]));
    assert_eq!(read(15), Ok(&bytes[15..16]));
    assert_eq!(read(16), Err("RVA is not inside any section"));
    assert_eq!(read(RVA), Ok(&bytes[16..32]));
    assert_eq!(reads.get(), 4);
}

#[test]
fn names_across_blocks() {
    use crate::{FileRegions, REGION_BLOCK_OVERLAP, REGION_BLOCK_SIZE, WHOLE_REGION_LIMIT};

    let format = Format::Pe32Plus;
    let mut bytes = image_bytes(format);
    let block = REGION_BLOCK_SIZE;
    let section_len = WHOLE_REGION_LIMIT + block;
    bytes.resize(RAW + section_len, 0);
    let section = OPTIONAL + format.directory_offset() + (DELAY_IMPORT_DIRECTORY + 1) * 8;
    put(&mut bytes, section + 8, (section_len as u32).to_le_bytes());
    put(&mut bytes, section + 16, (section_len as u32).to_le_bytes());

    let table = block - 7;
    let hint = 2 * block - 2;
    put(&mut bytes, RAW, (RVA + table as u32).to_le_bytes());
    put(
        &mut bytes,
        RAW + table,
        u64::from(RVA + hint as u32).to_le_bytes(),
    );
    let ordinal_count = REGION_BLOCK_OVERLAP / 8 + 4;
    for index in 1..=ordinal_count {
        put(
            &mut bytes,
            RAW + table + index * 8,
            0x8000_0000_0000_0011_u64.to_le_bytes(),
        );
    }
    let name = &mut bytes[RAW + hint + 2..][..super::MAX_NAME_LEN];
    name.fill(b'X');

    let mut image = Image::parse_headers(&bytes[PE..], PE, bytes.len() as u64).unwrap();
    let cache = FileRegions::new(Cursor::new(&bytes), image.sections.len() + 1, section_len);
    image
        .load_imports(&|index, offset, size, within| cache.read(index, offset, size, within))
        .unwrap();
    let symbols = &image.imports[0].symbols;
    assert_eq!(symbols.len(), ordinal_count + 1);
    assert_eq!(
        symbols[0],
        Import::Name(&bytes[RAW + hint + 2..][..super::MAX_NAME_LEN])
    );
    assert!(symbols[1..]
        .iter()
        .all(|symbol| *symbol == Import::Ordinal(17)));
    assert!(cache.regions[1].get().unwrap()[3].get().is_none());
}

#[test]
fn iat_fallback() {
    let mut bytes = image_bytes(Format::Pe32Plus);
    put(&mut bytes, RAW, [0; 4]);
    let image = Image::parse(&bytes, true).unwrap();
    assert_eq!(image.imports[0].symbols.len(), 2);
}

#[test]
fn no_imports() {
    let mut bytes = image_bytes(Format::Pe32);
    put(
        &mut bytes,
        OPTIONAL + Format::Pe32.directory_offset() + 8,
        [0; 8],
    );
    assert!(Image::parse(&bytes, true).unwrap().imports.is_empty());
}

#[test]
fn truncated_files() {
    let bytes = image_bytes(Format::Pe32Plus);
    for length in 0..bytes.len() {
        assert!(
            Image::parse(&bytes[..length], true).is_err(),
            "prefix length {length}"
        );
    }
}

#[test]
fn import_in_padding() {
    let mut bytes = image_bytes(Format::Pe32Plus);
    put(&mut bytes, RAW + 12, (RVA + 0x200).to_le_bytes());
    assert_eq!(
        Image::parse(&bytes, true).unwrap_err(),
        "RVA points past the section data"
    );
}

#[test]
fn unterminated_imports() {
    let mut bytes = image_bytes(Format::Pe32);
    put(
        &mut bytes,
        OPTIONAL + Format::Pe32.directory_offset() + 12,
        20_u32.to_le_bytes(),
    );
    let headers_only = Image::parse(&bytes, false).unwrap();
    assert_eq!(headers_only.sections.len(), 1);
    assert_eq!(
        Image::parse(&bytes, true).unwrap_err(),
        "import table never ends"
    );
}

#[test]
fn bad_directory_count() {
    let mut bytes = image_bytes(Format::Pe32);
    put(
        &mut bytes,
        OPTIONAL + Format::Pe32.directory_offset() - 4,
        u32::MAX.to_le_bytes(),
    );
    assert_eq!(
        Image::parse(&bytes, true).unwrap_err(),
        "bad data directory count"
    );
}

#[test]
fn bad_ordinal() {
    let mut bytes = image_bytes(Format::Pe32Plus);
    put(
        &mut bytes,
        RAW + 0x48,
        (0x8000_0000_0001_0011_u64).to_le_bytes(),
    );
    assert_eq!(
        Image::parse(&bytes, true).unwrap_err(),
        "bad import ordinal"
    );
}

#[test]
fn bad_imports() {
    let mut bytes = with_delay_imports(Format::Pe32Plus, false);
    put(&mut bytes, RAW + 12, (RVA + 0x200).to_le_bytes());
    let mut image = Image::parse(&bytes, false).unwrap();
    assert_eq!(
        image.load_imports(&|_, offset, size, within| {
            super::span(&bytes, offset + within, size - within)
        }),
        Err("RVA points past the section data")
    );
    assert_eq!(image.import_error, Some("RVA points past the section data"));
    assert!(image.imports.is_empty());
    assert_eq!(image.delay_import_error, None);
    assert_eq!(image.delay_imports[0].name, b"USER32.dll");
}

fn with_exports() -> Vec<u8> {
    let format = Format::Pe32Plus;
    let mut bytes = image_bytes(format);
    bytes.resize(RAW + 0x300, 0);
    let section = OPTIONAL + format.directory_offset() + (DELAY_IMPORT_DIRECTORY + 1) * 8;
    put(&mut bytes, section + 16, 0x300_u32.to_le_bytes());
    put(
        &mut bytes,
        OPTIONAL + format.directory_offset(),
        (RVA + 0x200).to_le_bytes(),
    );
    put(
        &mut bytes,
        OPTIONAL + format.directory_offset() + 4,
        0xa0_u32.to_le_bytes(),
    );

    let directory = RAW + 0x200;
    put(&mut bytes, directory + 12, (RVA + 0x280).to_le_bytes());
    put(&mut bytes, directory + 16, 1_u32.to_le_bytes());
    put(&mut bytes, directory + 20, 3_u32.to_le_bytes());
    put(&mut bytes, directory + 24, 2_u32.to_le_bytes());
    put(&mut bytes, directory + 28, (RVA + 0x230).to_le_bytes());
    put(&mut bytes, directory + 32, (RVA + 0x240).to_le_bytes());
    put(&mut bytes, directory + 36, (RVA + 0x248).to_le_bytes());
    put(&mut bytes, RAW + 0x230, 0x1010_u32.to_le_bytes());
    put(&mut bytes, RAW + 0x234, 0x1020_u32.to_le_bytes());
    put(&mut bytes, RAW + 0x238, (RVA + 0x290).to_le_bytes());
    put(&mut bytes, RAW + 0x240, (RVA + 0x28c).to_le_bytes());
    put(&mut bytes, RAW + 0x244, (RVA + 0x29c).to_le_bytes());
    put(&mut bytes, RAW + 0x248, 2_u16.to_le_bytes());
    put(&mut bytes, RAW + 0x24a, 0_u16.to_le_bytes());
    put(&mut bytes, RAW + 0x280, *b"hello.dll\0");
    put(&mut bytes, RAW + 0x28c, *b"Bar\0");
    put(&mut bytes, RAW + 0x290, *b"NTDLL.Baz\0");
    put(&mut bytes, RAW + 0x29c, *b"Foo\0");
    bytes
}

#[test]
fn exports() {
    let bytes = with_exports();
    let image = Image::parse(&bytes, true).unwrap();
    assert_eq!(image.export_name, b"hello.dll");
    assert_eq!(
        image.exports,
        [
            Export {
                ordinal: 1,
                rva: 0x1010,
                name: Some(b"Foo"),
                forward: None,
            },
            Export {
                ordinal: 2,
                rva: 0x1020,
                name: None,
                forward: None,
            },
            Export {
                ordinal: 3,
                rva: RVA + 0x290,
                name: Some(b"Bar"),
                forward: Some(b"NTDLL.Baz"),
            },
        ]
    );
    assert_eq!(image.imports[0].name, b"KERNEL32.dll");
}

#[test]
fn bad_exports() {
    let mut bytes = with_exports();
    put(&mut bytes, RAW + 0x248, 3_u16.to_le_bytes());
    assert_eq!(Image::parse(&bytes, true).unwrap_err(), "bad export table");

    let mut bytes = with_exports();
    put(&mut bytes, RAW + 0x200 + 20, 0x10001_u32.to_le_bytes());
    assert_eq!(Image::parse(&bytes, true).unwrap_err(), "too many exports");
}
