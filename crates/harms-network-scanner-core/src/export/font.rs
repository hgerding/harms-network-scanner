//! Takes the few letters that a PDF needs out of a font of this computer. Only the fonts that come
//! with the system are read, and a damaged one is skipped: every place is looked up with a check.

use std::collections::BTreeMap;
use std::ops::Range;

/// Fonts that together know most writing, with the plainest first.
const FILES: &[&str] = &[
    #[cfg(windows)]
    "segoeui.ttf",
    #[cfg(windows)]
    "arial.ttf",
    #[cfg(windows)]
    "msyh.ttc",
    #[cfg(windows)]
    "simsun.ttc",
    #[cfg(windows)]
    "msgothic.ttc",
    #[cfg(windows)]
    "malgun.ttf",
    #[cfg(windows)]
    "msjh.ttc",
    #[cfg(target_os = "macos")]
    "/System/Library/Fonts/Supplemental/Arial.ttf",
    #[cfg(target_os = "macos")]
    "/System/Library/Fonts/Supplemental/Arial Unicode.ttf",
    #[cfg(target_os = "macos")]
    "/Library/Fonts/Arial Unicode.ttf",
    #[cfg(target_os = "openbsd")]
    "/usr/X11R6/lib/X11/fonts/TTF/DejaVuSans.ttf",
    #[cfg(target_os = "linux")]
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    #[cfg(target_os = "linux")]
    "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf",
    #[cfg(target_os = "linux")]
    "/usr/share/fonts/TTF/DejaVuSans.ttf",
    #[cfg(target_os = "linux")]
    "/usr/share/fonts/truetype/droid/DroidSansFallbackFull.ttf",
    #[cfg(target_os = "linux")]
    "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
    #[cfg(target_os = "linux")]
    "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc",
];

pub struct Font {
    data: Vec<u8>,
    tables: BTreeMap<[u8; 4], Range<usize>>,
    /// The letters in use: the old number of the shape, and the letter.
    pub used: Vec<(u16, char)>,
    known: BTreeMap<char, u16>,
}

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(data.get(at..at.checked_add(2)?)?.try_into().ok()?))
}

fn u32_at(data: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_be_bytes(data.get(at..at.checked_add(4)?)?.try_into().ok()?) as usize)
}

impl Font {
    fn read(data: Vec<u8>) -> Option<Self> {
        let start = if data.starts_with(b"ttcf") { u32_at(&data, 12)? } else { 0 };
        let mut tables = BTreeMap::new();
        for index in 0..usize::from(u16_at(&data, start + 4)?) {
            let entry = start + 12 + index * 16;
            let name: [u8; 4] = data.get(entry..entry + 4)?.try_into().ok()?;
            let from = u32_at(&data, entry + 8)?;
            let to = from.checked_add(u32_at(&data, entry + 12)?)?;
            data.get(from..to)?;
            tables.insert(name, from..to);
        }
        let font = Self { data, tables, used: vec![(0, '\u{fffd}')], known: BTreeMap::new() };
        // Some fonts may not be put into other files. The font itself says so.
        let allowed = font.table(b"OS/2").and_then(|os2| u16_at(os2, 8)).is_none_or(|rights| rights & 0xf != 2);
        let complete = [b"head", b"hhea", b"hmtx", b"maxp", b"loca", b"glyf", b"cmap"];
        (allowed && complete.iter().all(|name| font.table(name).is_some())).then_some(font)
    }

    fn table(&self, name: &[u8; 4]) -> Option<&[u8]> {
        self.data.get(self.tables.get(name)?.clone())
    }

    /// The number of the shape in the font.
    fn shape(&self, letter: char) -> Option<u16> {
        let cmap = self.table(b"cmap")?;
        let code = letter as usize;
        let maps = (0..usize::from(u16_at(cmap, 2)?)).filter_map(|index| {
            let entry = 4 + index * 8;
            let unicode = matches!((u16_at(cmap, entry)?, u16_at(cmap, entry + 2)?), (0, _) | (3, 1 | 10));
            cmap.get(u32_at(cmap, entry + 4)?..).filter(|_| unicode)
        });
        let found = |map: &[u8]| -> Option<u16> {
            match u16_at(map, 0)? {
                4 => {
                    let double = usize::from(u16_at(map, 6)?);
                    let part =
                        (0..double / 2).find(|i| u16_at(map, 14 + i * 2).is_some_and(|end| code <= end.into()))?;
                    let first = usize::from(u16_at(map, 16 + double + part * 2)?);
                    let shift = usize::from(u16_at(map, 16 + double * 2 + part * 2)?);
                    let place = 16 + double * 3 + part * 2;
                    let offset = usize::from(u16_at(map, place)?);
                    if code < first {
                        return None;
                    }
                    let shape = match offset {
                        0 => code,
                        _ => match u16_at(map, place + offset + (code - first) * 2)? {
                            0 => return None,
                            shape => shape.into(),
                        },
                    };
                    Some(((shape + shift) & 0xffff) as u16)
                }
                12 => (0..u32_at(map, 12)?.min(map.len() / 12)).find_map(|index| {
                    let group = 16 + index * 12;
                    let (first, last) = (u32_at(map, group)?, u32_at(map, group + 4)?);
                    let shape = (first..=last).contains(&code).then(|| u32_at(map, group + 8))?? + code - first;
                    u16::try_from(shape).ok()
                }),
                _ => None,
            }
        };
        maps.into_iter().find_map(found).filter(|shape| *shape != 0)
    }

    /// The number of the letter in the small font, which grows with it.
    fn take(&mut self, letter: char) -> Option<u16> {
        if let Some(number) = self.known.get(&letter) {
            return Some(*number);
        }
        let shape = self.shape(letter)?;
        self.outline(shape)?;
        let number = u16::try_from(self.used.len()).ok()?;
        self.used.push((shape, letter));
        self.known.insert(letter, number);
        Some(number)
    }

    /// In thousandths of the height of the letters.
    pub fn width(&self, shape: u16) -> usize {
        let find = || {
            let units = usize::from(u16_at(self.table(b"head")?, 18)?).max(1);
            let count = usize::from(u16_at(self.table(b"hhea")?, 34)?);
            let index = usize::from(shape).min(count.checked_sub(1)?);
            Some(usize::from(u16_at(self.table(b"hmtx")?, index * 4)?) * 1000 / units)
        };
        find().unwrap_or(1000)
    }

    fn outline(&self, shape: u16) -> Option<&[u8]> {
        let loca = self.table(b"loca")?;
        let at = |index: usize| match u16_at(self.table(b"head")?, 50)? {
            0 => Some(usize::from(u16_at(loca, index * 2)?) * 2),
            _ => u32_at(loca, index * 4),
        };
        self.table(b"glyf")?.get(at(shape.into())?..at(usize::from(shape) + 1)?)
    }

    /// A font with only the used letters, numbered from 0 in the order they came.
    pub fn small(&self) -> Option<Vec<u8>> {
        let mut shapes: Vec<u16> = self.used.iter().map(|(shape, _)| *shape).collect();
        let (mut glyf, mut loca, mut hmtx) = (Vec::new(), Vec::new(), Vec::new());
        let mut index = 0;
        // Letters with accents point to other shapes, which join the list on the way.
        while index < shapes.len() {
            loca.extend((glyf.len() as u32).to_be_bytes());
            let mut outline = self.outline(shapes[index])?.to_vec();
            if u16_at(&outline, 0).is_some_and(|contours| contours & 0x8000 != 0) {
                let mut at = 10;
                loop {
                    let (flags, part) = (u16_at(&outline, at)?, u16_at(&outline, at + 2)?);
                    let number = shapes.iter().position(|shape| *shape == part).unwrap_or_else(|| {
                        shapes.push(part);
                        shapes.len() - 1
                    });
                    outline[at + 2..at + 4].copy_from_slice(&u16::try_from(number).ok()?.to_be_bytes());
                    at += 4 + if flags & 1 != 0 { 4 } else { 2 };
                    at += match flags {
                        f if f & 0x8 != 0 => 2,
                        f if f & 0x40 != 0 => 4,
                        f if f & 0x80 != 0 => 8,
                        _ => 0,
                    };
                    if flags & 0x20 == 0 {
                        break;
                    }
                }
            }
            outline.resize(outline.len().next_multiple_of(4), 0);
            glyf.extend(outline);
            let units = u16_at(self.table(b"head")?, 18)?;
            hmtx.extend(((self.width(shapes[index]) * usize::from(units) / 1000) as u16).to_be_bytes());
            hmtx.extend(self.side(shapes[index]).unwrap_or(0).to_be_bytes());
            index += 1;
        }
        loca.extend((glyf.len() as u32).to_be_bytes());
        let count = u16::try_from(shapes.len()).ok()?.to_be_bytes();
        let changed = |name, at: usize, value: [u8; 2]| {
            let mut table = self.table(name)?.to_vec();
            table.get_mut(at..at + 2)?.copy_from_slice(&value);
            Some(table)
        };
        let mut tables = vec![
            (*b"glyf", glyf),
            (*b"head", changed(b"head", 50, [0, 1])?),
            (*b"hhea", changed(b"hhea", 34, count)?),
            (*b"hmtx", hmtx),
            (*b"loca", loca),
            (*b"maxp", changed(b"maxp", 4, count)?),
        ];
        for name in [b"cvt ", b"fpgm", b"prep"] {
            tables.extend(self.table(name).map(|table| (*name, table.to_vec())));
        }
        tables.sort_by_key(|(name, _)| *name);
        Some(assemble(&tables))
    }

    /// The empty room before the letter.
    fn side(&self, shape: u16) -> Option<u16> {
        let count = usize::from(u16_at(self.table(b"hhea")?, 34)?);
        let shape = usize::from(shape);
        let at = if shape < count { shape * 4 + 2 } else { count * 4 + (shape - count) * 2 };
        u16_at(self.table(b"hmtx")?, at)
    }
}

fn assemble(tables: &[([u8; 4], Vec<u8>)]) -> Vec<u8> {
    let count = tables.len() as u16;
    let power = 1 << count.ilog2();
    let mut out = vec![0, 1, 0, 0];
    for number in [count, power * 16, power.ilog2() as u16, (count - power) * 16] {
        out.extend(number.to_be_bytes());
    }
    let mut at = 12 + 16 * tables.len();
    for (name, table) in tables {
        let sum = table.chunks(4).fold(0u32, |sum, four| {
            let mut word = [0; 4];
            word[..four.len()].copy_from_slice(four);
            sum.wrapping_add(u32::from_be_bytes(word))
        });
        out.extend(name);
        for number in [sum, at as u32, table.len() as u32] {
            out.extend(number.to_be_bytes());
        }
        at += table.len().next_multiple_of(4);
    }
    for (_, table) in tables {
        out.extend(table);
        out.resize(out.len().next_multiple_of(4), 0);
    }
    out
}

/// The fonts of this computer, each read when the ones before it do not know a letter.
#[derive(Default)]
pub struct Fonts {
    pub open: Vec<Font>,
    tried: usize,
}

impl Fonts {
    /// Which font has the letter, its number in the small font, and its width.
    pub fn find(&mut self, letter: char) -> Option<(usize, u16, usize)> {
        let mut index = 0;
        loop {
            while index >= self.open.len() {
                let file = FILES.get(self.tried)?;
                self.tried += 1;
                #[cfg(windows)]
                let file = std::path::PathBuf::from(std::env::var_os("SystemRoot")?).join("Fonts").join(file);
                self.open.extend(std::fs::read(file).ok().and_then(Font::read));
            }
            let font = &mut self.open[index];
            if let Some(number) = font.take(letter) {
                return Some((index, number, font.width(font.used[usize::from(number)].0)));
            }
            index += 1;
        }
    }
}
