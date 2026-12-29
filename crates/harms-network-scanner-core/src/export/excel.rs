//! An Excel workbook: a few small XML files in a ZIP file that does not compress. Every text is
//! stored as text, so Excel runs nothing and changes no address into a number or a date.

use super::Report;
use super::data::escape;

const MAIN: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
const RELATIONS: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const HEAD: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n";
/// Excel refuses more in one cell, counted the way Windows counts.
const MOST: usize = 32_000;

enum Cell {
    Text(String),
    Bold(String),
    Number(usize),
}

fn text(value: &str) -> String {
    let mut length = 0;
    let short: String = value
        .chars()
        .take_while(|c| {
            length += c.len_utf16();
            length <= MOST
        })
        .collect();
    // Line ends are the only control characters that stay, and Excel reads _x0041_ as a letter.
    let lines: Vec<_> = short.split('\n').map(|line| escape(line).replace("_x", "_x005F_x")).collect();
    lines.join("\n")
}

fn sheet(widths: &[u32], heading: bool, rows: &[Vec<Cell>]) -> String {
    let mut x = format!("{HEAD}<worksheet xmlns=\"{MAIN}\">");
    if heading {
        x.push_str(
            "<sheetViews><sheetView workbookViewId=\"0\"><pane ySplit=\"1\" topLeftCell=\"A2\" \
             activePane=\"bottomLeft\" state=\"frozen\"/></sheetView></sheetViews>",
        );
    }
    x.push_str("<cols>");
    for (index, width) in widths.iter().enumerate() {
        let column = index + 1;
        x.push_str(&format!("<col min=\"{column}\" max=\"{column}\" width=\"{width}\" customWidth=\"1\"/>"));
    }
    x.push_str("</cols><sheetData>");
    for (index, row) in rows.iter().enumerate() {
        let number = index + 1;
        x.push_str(&format!("<row r=\"{number}\">"));
        for (cell, letter) in row.iter().zip('A'..='Z') {
            let place = format!("{letter}{number}");
            x.push_str(&match cell {
                Cell::Number(value) => format!("<c r=\"{place}\" s=\"3\"><v>{value}</v></c>"),
                Cell::Text(value) | Cell::Bold(value) => format!(
                    "<c r=\"{place}\" s=\"{}\" t=\"inlineStr\"><is><t xml:space=\"preserve\">{}</t></is></c>",
                    if matches!(cell, Cell::Bold(_)) { 2 } else { 1 },
                    text(value)
                ),
            });
        }
        x.push_str("</row>");
    }
    x.push_str("</sheetData>");
    if heading {
        let last = char::from(b'A' + widths.len() as u8 - 1);
        x.push_str(&format!("<autoFilter ref=\"A1:{last}{}\"/>", rows.len()));
    }
    x + "</worksheet>"
}

pub fn workbook(report: &Report) -> Vec<u8> {
    let words = |cells: &[&String]| cells.iter().map(|cell| Cell::Text(cell.to_string())).collect::<Vec<_>>();
    let mut devices = vec![report.heads.iter().cloned().map(Cell::Bold).collect::<Vec<_>>()];
    let mut ports = vec![report.port_heads.iter().cloned().map(Cell::Bold).collect::<Vec<_>>()];
    for row in &report.rows {
        let open: Vec<_> = row.ports.iter().map(super::Port::text).collect();
        devices.push(words(&[&row.ip, &row.name, &row.kind, &row.mac, &open.join("\n"), &row.others]));
        for port in &row.ports {
            let mut cells = words(&[&row.ip, &row.name]);
            cells.push(Cell::Number(port.number.into()));
            cells.extend(words(&[&port.proto.to_string(), &port.service, &port.banner]));
            ports.push(cells);
        }
    }
    let mut about = vec![vec![Cell::Bold(report.title.clone())]];
    about.extend(report.facts.iter().map(|(what, value)| vec![Cell::Bold(what.clone()), Cell::Text(value.clone())]));
    about.extend(report.notes.iter().map(|note| vec![Cell::Text(note.clone())]));
    let sheets = [
        sheet(&[17, 28, 34, 36, 60, 24], true, &devices),
        sheet(&[17, 28, 9, 11, 18, 70], true, &ports),
        sheet(&[34, 70], false, &about),
    ];
    // Excel wants short names without these signs, and no two the same.
    let mut names = Vec::<String>::new();
    for name in [&report.sheets[0], &report.sheets[1], &report.sheets[2]] {
        let mut name: String = name.chars().filter(|c| !"[]:*?/\\'".contains(*c)).take(28).collect();
        if name.is_empty() || names.contains(&name) {
            name = format!("{name} {}", names.len() + 1);
        }
        names.push(name);
    }
    let mut types = format!(
        "{HEAD}<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
         <Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
         <Default Extension=\"xml\" ContentType=\"application/xml\"/>"
    );
    let kind = "application/vnd.openxmlformats-officedocument.spreadsheetml";
    let mut book = format!("{HEAD}<workbook xmlns=\"{MAIN}\" xmlns:r=\"{RELATIONS}\"><sheets>");
    let package = "http://schemas.openxmlformats.org/package/2006/relationships";
    let mut links = format!("{HEAD}<Relationships xmlns=\"{package}\">");
    for (index, name) in names.iter().enumerate() {
        let n = index + 1;
        types.push_str(&format!(
            "<Override PartName=\"/xl/worksheets/sheet{n}.xml\" ContentType=\"{kind}.worksheet+xml\"/>"
        ));
        book.push_str(&format!("<sheet name=\"{}\" sheetId=\"{n}\" r:id=\"rId{n}\"/>", escape(name)));
        links.push_str(&format!(
            "<Relationship Id=\"rId{n}\" Type=\"{RELATIONS}/worksheet\" Target=\"worksheets/sheet{n}.xml\"/>"
        ));
    }
    types.push_str(&format!(
        "<Override PartName=\"/xl/workbook.xml\" ContentType=\"{kind}.sheet.main+xml\"/>\
         <Override PartName=\"/xl/styles.xml\" ContentType=\"{kind}.styles+xml\"/></Types>"
    ));
    book.push_str("</sheets></workbook>");
    links.push_str(&format!(
        "<Relationship Id=\"rId4\" Type=\"{RELATIONS}/styles\" Target=\"styles.xml\"/></Relationships>"
    ));
    let start = format!(
        "{HEAD}<Relationships xmlns=\"{package}\">\
         <Relationship Id=\"rId1\" Type=\"{RELATIONS}/officeDocument\" Target=\"xl/workbook.xml\"/></Relationships>"
    );
    let align = "<alignment vertical=\"top\" wrapText=\"1\"/>";
    let styles = format!(
        "{HEAD}<styleSheet xmlns=\"{MAIN}\">\
         <fonts count=\"2\"><font><sz val=\"11\"/><name val=\"Calibri\"/></font>\
         <font><b/><sz val=\"11\"/><name val=\"Calibri\"/></font></fonts>\
         <fills count=\"3\"><fill><patternFill patternType=\"none\"/></fill>\
         <fill><patternFill patternType=\"gray125\"/></fill>\
         <fill><patternFill patternType=\"solid\"><fgColor rgb=\"FFE4EBF4\"/></patternFill></fill></fills>\
         <borders count=\"1\"><border/></borders>\
         <cellStyleXfs count=\"1\"><xf/></cellStyleXfs>\
         <cellXfs count=\"4\"><xf xfId=\"0\"/>\
         <xf xfId=\"0\" numFmtId=\"49\" applyNumberFormat=\"1\" quotePrefix=\"1\" applyAlignment=\"1\">{align}</xf>\
         <xf xfId=\"0\" numFmtId=\"49\" applyNumberFormat=\"1\" fontId=\"1\" applyFont=\"1\" fillId=\"2\" \
         applyFill=\"1\" applyAlignment=\"1\">{align}</xf>\
         <xf xfId=\"0\" applyAlignment=\"1\"><alignment vertical=\"top\"/></xf></cellXfs>\
         <cellStyles count=\"1\"><cellStyle name=\"Normal\" xfId=\"0\" builtinId=\"0\"/></cellStyles></styleSheet>"
    );
    zip(&[
        ("[Content_Types].xml", types),
        ("_rels/.rels", start),
        ("xl/workbook.xml", book),
        ("xl/_rels/workbook.xml.rels", links),
        ("xl/styles.xml", styles),
        ("xl/worksheets/sheet1.xml", sheets[0].clone()),
        ("xl/worksheets/sheet2.xml", sheets[1].clone()),
        ("xl/worksheets/sheet3.xml", sheets[2].clone()),
    ])
}

/// The checksum that ZIP uses.
fn crc(bytes: &[u8]) -> u32 {
    let table: [u32; 256] = std::array::from_fn(|index| {
        (0..8).fold(index as u32, |value, _| if value & 1 == 1 { value >> 1 ^ 0xedb8_8320 } else { value >> 1 })
    });
    !bytes.iter().fold(!0, |crc, byte| crc >> 8 ^ table[((crc ^ u32::from(*byte)) & 0xff) as usize])
}

/// Files next to each other without compression. Far below 4 GB, which this simple form can hold.
fn zip(files: &[(&str, String)]) -> Vec<u8> {
    let (mut out, mut list) = (Vec::new(), Vec::new());
    for (name, content) in files {
        let start = out.len() as u32;
        let mut facts = Vec::new();
        // Version 2.0, names in UTF-8, not compressed, and 1 January 1980 as the time.
        for number in [20u16, 0x800, 0, 0, 0x21] {
            facts.extend(number.to_le_bytes());
        }
        for number in [crc(content.as_bytes()), content.len() as u32, content.len() as u32] {
            facts.extend(number.to_le_bytes());
        }
        facts.extend((name.len() as u16).to_le_bytes());
        out.extend(b"PK\x03\x04");
        out.extend(&facts);
        out.extend([0; 2]);
        out.extend(name.as_bytes());
        out.extend(content.as_bytes());
        list.extend(b"PK\x01\x02\x14\x00");
        list.extend(&facts);
        list.extend([0; 12]);
        list.extend(start.to_le_bytes());
        list.extend(name.as_bytes());
    }
    let (count, start) = (files.len() as u16, out.len() as u32);
    out.extend(&list);
    out.extend(b"PK\x05\x06\x00\x00\x00\x00");
    out.extend(count.to_le_bytes());
    out.extend(count.to_le_bytes());
    out.extend((list.len() as u32).to_le_bytes());
    out.extend(start.to_le_bytes());
    out.extend([0; 2]);
    out
}
