//! A PDF of the report. Most of it uses the letters that every PDF program has. For other writing,
//! such as Chinese, the needed letters are copied from a font of this computer into the file.

use std::fmt::Write;

use super::Report;
use super::font::{Font, Fonts};
use crate::{DISPLAY_NAME, VERSION};

/// Fits on A4 and on Letter, lying on its side.
const PAGE: (f32, f32) = (792.0, 595.0);
const EDGE: f32 = 36.0;
const COLUMNS: [f32; 6] = [92.0, 112.0, 122.0, 122.0, 206.0, 66.0];
const SIZE: f32 = 8.0;
const LINE: f32 = 10.5;

/// The widths of the letters in Helvetica from the space on, in thousandths of their height.
const WIDTHS: [u16; 95] = [
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556,
    556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833,
    722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556,
    556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334,
    260, 334, 584,
];

#[derive(Clone, Copy, PartialEq)]
enum Face {
    Plain,
    /// One of the fonts of this computer.
    Own(usize),
    /// Not in the file: the PDF program takes a font of its own for East Asian writing.
    Asian,
}

/// Where a letter comes from, its number there, and its width.
type Letter = (Face, u16, usize);

fn plain(letter: char) -> Option<Letter> {
    let code = letter as u32;
    let (number, width) = match letter {
        ' '..='~' => (code, WIDTHS[code as usize - 32].into()),
        '\u{a0}'..='\u{bf}' => (code, 500),
        '\u{c0}'..='\u{de}' => (code, 722),
        '\u{df}'..='\u{ff}' => (code, 556),
        '€' => (0x80, 556),
        '…' => (0x85, 1000),
        '‘' => (0x91, 222),
        '’' => (0x92, 222),
        '“' => (0x93, 333),
        '”' => (0x94, 333),
        '•' => (0x95, 350),
        '–' => (0x96, 556),
        '—' => (0x97, 1000),
        'Š' => (0x8a, 667),
        'š' => (0x9a, 500),
        'Œ' => (0x8c, 1000),
        'œ' => (0x9c, 944),
        'Ž' => (0x8e, 611),
        'ž' => (0x9e, 500),
        'Ÿ' => (0x9f, 667),
        _ => return None,
    };
    Some((Face::Plain, number as u16, width))
}

struct Document {
    fonts: Fonts,
    pages: Vec<String>,
    /// Whether a letter had to be left to the PDF program.
    asian: bool,
    /// How much room is left on the page, from the bottom.
    y: f32,
}

impl Document {
    fn letter(&mut self, letter: char) -> Letter {
        if let Some(found) = plain(letter) {
            return found;
        }
        if let Some((font, number, width)) = self.fonts.find(letter) {
            return (Face::Own(font), number, width);
        }
        match u16::try_from(letter as u32) {
            Ok(code @ (0x2e80..=0xd7ff | 0xf900..=0xffef)) => {
                self.asian = true;
                (Face::Asian, code, 1000)
            }
            _ => (Face::Plain, u16::from(b'?'), 556),
        }
    }

    /// Lines that fit in the width, broken at spaces where there are any.
    fn wrap(&mut self, text: &str, room: f32, size: f32) -> Vec<Vec<Letter>> {
        let room = (room * 1000.0 / size) as usize;
        let mut lines = Vec::new();
        for part in text.split('\n') {
            let (mut line, mut width, mut space) = (Vec::<Letter>::new(), 0, None);
            for letter in part.chars() {
                let letter = self.letter(letter);
                if width + letter.2 > room && !line.is_empty() {
                    let rest = space.map(|at: usize| line.split_off(at)).unwrap_or_default();
                    lines.push(std::mem::replace(&mut line, rest));
                    width = line.iter().map(|letter| letter.2).sum();
                    space = None;
                }
                width += letter.2;
                line.push(letter);
                if letter.0 == Face::Plain && letter.1 == 32 {
                    space = Some(line.len());
                }
            }
            lines.push(line);
        }
        lines
    }

    fn page(&mut self) -> &mut String {
        if self.pages.is_empty() {
            self.pages.push(String::new());
        }
        self.pages.last_mut().expect("one was just made")
    }

    fn turn(&mut self) {
        self.pages.push(String::new());
        self.y = PAGE.1 - EDGE;
    }

    fn draw(&mut self, x: f32, y: f32, size: f32, bold: bool, line: &[Letter]) {
        let page = self.page();
        let _ = write!(page, "BT {x:.1} {y:.1} Td ");
        for run in line.chunk_by(|a, b| a.0 == b.0) {
            let (name, bytes): (String, Vec<u8>) = match run[0].0 {
                Face::Plain => (if bold { "B" } else { "R" }.into(), run.iter().map(|letter| letter.1 as u8).collect()),
                Face::Own(index) => (format!("O{index}"), run.iter().flat_map(|l| l.1.to_be_bytes()).collect()),
                Face::Asian => ("A".into(), run.iter().flat_map(|l| l.1.to_be_bytes()).collect()),
            };
            let _ = write!(page, "/{name} {size} Tf <");
            for byte in bytes {
                let _ = write!(page, "{byte:02x}");
            }
            page.push_str("> Tj ");
        }
        page.push_str("ET\n");
    }

    fn paragraph(&mut self, text: &str, size: f32, bold: bool) {
        // The measured letters are the thin ones, and the bold ones are up to a tenth wider.
        let room = (PAGE.0 - 2.0 * EDGE) * if bold { 0.88 } else { 1.0 };
        for line in self.wrap(text, room, size) {
            let height = size * 1.35;
            if self.y < EDGE + height {
                self.turn();
            }
            self.y -= height;
            self.draw(EDGE, self.y, size, bold, &line);
        }
    }

    fn row(&mut self, cells: &[String], bold: bool) -> Vec<Vec<Vec<Letter>>> {
        let widths = COLUMNS.map(|width| (width - 8.0) * if bold { 0.88 } else { 1.0 });
        cells.iter().zip(widths).map(|(cell, room)| self.wrap(cell, room, SIZE)).collect()
    }

    fn heads(&mut self, heads: &[String; 6]) {
        let cells = self.row(heads, true);
        let height = cells.iter().map(Vec::len).max().unwrap_or(1) as f32 * LINE + 5.0;
        let bottom = self.y - height;
        let _ = writeln!(
            self.page(),
            "0.92 0.94 0.97 rg {EDGE} {bottom:.1} {:.1} {height:.1} re f 0 0 0 rg",
            PAGE.0 - 2.0 * EDGE
        );
        let y = self.y;
        let mut x = EDGE + 4.0;
        for (cell, width) in cells.iter().zip(COLUMNS) {
            for (index, line) in cell.iter().enumerate() {
                self.draw(x, y - LINE * (index as f32 + 1.0) + 0.5, SIZE, true, line);
            }
            x += width;
        }
        self.y = bottom;
    }

    fn table(&mut self, report: &Report) {
        if self.y < EDGE + 60.0 {
            self.turn();
        }
        self.heads(&report.heads);
        for row in &report.rows {
            let ports: Vec<_> = row.ports.iter().map(super::Port::text).collect();
            let cells = [&row.ip, &row.name, &row.kind, &row.mac, &ports.join("\n"), &row.others].map(String::clone);
            let cells = self.row(&cells, false);
            let lines = cells.iter().map(Vec::len).max().unwrap_or(1);
            let height = lines as f32 * LINE + 6.0;
            // A row stays together, unless it is longer than a page by itself.
            if self.y - height < EDGE + 12.0 && height < PAGE.1 - 3.0 * EDGE - 40.0 {
                self.turn();
                self.heads(&report.heads);
            }
            for index in 0..lines {
                if self.y < EDGE + 12.0 + LINE {
                    self.turn();
                    self.heads(&report.heads);
                }
                self.y -= LINE;
                let y = self.y;
                let mut x = EDGE + 4.0;
                for (cell, width) in cells.iter().zip(COLUMNS) {
                    if let Some(line) = cell.get(index).filter(|line| !line.is_empty()) {
                        self.draw(x, y, SIZE, false, line);
                    }
                    x += width;
                }
            }
            self.y -= 6.0;
            let y = self.y + 1.5;
            let _ = writeln!(self.page(), "0.8 G 0.5 w {EDGE} {y:.1} m {:.1} {y:.1} l S", PAGE.0 - EDGE);
        }
    }
}

pub fn document(report: &Report) -> Vec<u8> {
    let mut document = Document { fonts: Fonts::default(), pages: Vec::new(), asian: false, y: PAGE.1 - EDGE };
    document.paragraph(&report.title, 16.0, true);
    document.y -= 4.0;
    for (what, value) in &report.facts {
        document.paragraph(&format!("{what}: {value}"), 9.0, false);
    }
    document.y -= 10.0;
    if !report.rows.is_empty() {
        document.table(report);
    }
    document.y -= 6.0;
    for note in &report.notes {
        document.paragraph(note, 9.0, false);
    }
    let foot = format!("{DISPLAY_NAME} {VERSION}");
    let count = document.pages.len();
    for index in 0..count {
        let foot = document.wrap(&format!("{foot}    {} / {count}", index + 1), PAGE.0, 7.0).swap_remove(0);
        let last = std::mem::take(&mut document.pages[index]);
        document.pages.push(last);
        document.draw(EDGE, 20.0, 7.0, false, &foot);
        document.pages[index] = document.pages.pop().unwrap_or_default();
    }
    write(&document)
}

fn stream(content: &[u8], extra: &str) -> Vec<u8> {
    let mut out = format!("<</Length {}{extra}>>stream\n", content.len()).into_bytes();
    out.extend(content);
    out.extend(b"\nendstream");
    out
}

/// Tells a PDF program which letters the numbers mean, so that people can search and copy.
fn letters(font: &Font) -> String {
    let mut map = String::from(
        "/CIDInit /ProcSet findresource begin 12 dict begin begincmap /CMapName /Letters def /CMapType 2 def\n\
         1 begincodespacerange <0000> <ffff> endcodespacerange\n",
    );
    let all: Vec<_> = font.used.iter().enumerate().skip(1).collect();
    for hundred in all.chunks(100) {
        let _ = writeln!(map, "{} beginbfchar", hundred.len());
        for (number, (_, letter)) in hundred {
            let _ = write!(map, "<{number:04x}> <");
            for unit in letter.encode_utf16(&mut [0; 2]) {
                let _ = write!(map, "{unit:04x}");
            }
            map.push_str(">\n");
        }
        map.push_str("endbfchar\n");
    }
    map + "endcmap CMapName currentdict /CMap defineresource pop end end"
}

fn write(document: &Document) -> Vec<u8> {
    // 1 is the start, 2 the list of pages, 3 the fonts, and the rest follows.
    let mut objects: Vec<Vec<u8>> = vec![b"<</Type/Catalog/Pages 2 0 R>>".to_vec(), Vec::new(), Vec::new()];
    let add = |objects: &mut Vec<Vec<u8>>, content: Vec<u8>| {
        objects.push(content);
        objects.len()
    };
    let mut fonts = String::from(
        "<</Font<<\
         /R<</Type/Font/Subtype/Type1/BaseFont/Helvetica/Encoding/WinAnsiEncoding>>\
         /B<</Type/Font/Subtype/Type1/BaseFont/Helvetica-Bold/Encoding/WinAnsiEncoding>>",
    );
    if document.asian {
        fonts.push_str(
            "/A<</Type/Font/Subtype/Type0/BaseFont/STSong-Light/Encoding/UniGB-UCS2-H/DescendantFonts[\
             <</Type/Font/Subtype/CIDFontType0/BaseFont/STSong-Light/DW 1000\
             /CIDSystemInfo<</Registry(Adobe)/Ordering(GB1)/Supplement 4>>\
             /FontDescriptor<</Type/FontDescriptor/FontName/STSong-Light/Flags 6/FontBBox[-25 -254 1000 880]\
             /ItalicAngle 0/Ascent 880/Descent -120/CapHeight 880/StemV 93>>>>]>>",
        );
    }
    for (index, font) in document.fonts.open.iter().enumerate().filter(|(_, font)| font.used.len() > 1) {
        let Some(small) = font.small() else { continue };
        let file = add(&mut objects, stream(&small, &format!("/Length1 {}", small.len())));
        let map = add(&mut objects, stream(letters(font).as_bytes(), ""));
        let widths: Vec<_> = font.used.iter().map(|(shape, _)| font.width(*shape).to_string()).collect();
        let _ = write!(
            fonts,
            "/O{index}<</Type/Font/Subtype/Type0/BaseFont/AAAAA{0}+Letters/Encoding/Identity-H/ToUnicode {map} 0 R\
             /DescendantFonts[<</Type/Font/Subtype/CIDFontType2/BaseFont/AAAAA{0}+Letters/CIDToGIDMap/Identity\
             /CIDSystemInfo<</Registry(Adobe)/Ordering(Identity)/Supplement 0>>/DW 1000/W[0[{1}]]\
             /FontDescriptor<</Type/FontDescriptor/FontName/AAAAA{0}+Letters/Flags 4/FontBBox[-500 -300 1500 1000]\
             /ItalicAngle 0/Ascent 900/Descent -200/CapHeight 700/StemV 80/FontFile2 {file} 0 R>>>>]>>",
            char::from(b'A' + (index % 26) as u8),
            widths.join(" "),
        );
    }
    objects[2] = (fonts + ">>>>").into_bytes();
    let mut kids = String::new();
    for page in &document.pages {
        let content = add(&mut objects, stream(page.as_bytes(), ""));
        let page = format!(
            "<</Type/Page/Parent 2 0 R/MediaBox[0 0 {} {}]/Resources 3 0 R/Contents {content} 0 R>>",
            PAGE.0, PAGE.1
        );
        let _ = write!(kids, "{} 0 R ", add(&mut objects, page.into_bytes()));
    }
    objects[1] = format!("<</Type/Pages/Kids[{kids}]/Count {}>>", document.pages.len()).into_bytes();
    let mut out = b"%PDF-1.5\n%\xe2\xe3\xcf\xd3\n".to_vec();
    let mut places = String::new();
    for (index, object) in objects.iter().enumerate() {
        let _ = writeln!(places, "{:010} 00000 n ", out.len());
        out.extend(format!("{} 0 obj\n", index + 1).bytes());
        out.extend(object);
        out.extend(b"\nendobj\n");
    }
    let (start, size) = (out.len(), objects.len() + 1);
    out.extend(
        format!(
            "xref\n0 {size}\n0000000000 65535 f \n{places}trailer\n<</Size {size}/Root 1 0 R>>\nstartxref\n{start}\n%%EOF\n"
        )
        .bytes(),
    );
    out
}
