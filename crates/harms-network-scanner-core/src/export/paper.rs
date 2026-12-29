//! Reports for people, as text.

use std::fmt::Write;

use super::data::escape;
use super::{Report, clean};

const STYLE: &str = "\
body{font:14px/1.45 system-ui,'Segoe UI',sans-serif;color:#1a2330;margin:32px;max-width:1200px}\
h1{font-size:22px;margin:0 0 12px}\
table{border-collapse:collapse;width:100%;margin:18px 0}\
th,td{text-align:left;vertical-align:top;padding:6px 10px;border-bottom:1px solid #d5dbe3;overflow-wrap:anywhere}\
th{background:#eef2f7;font-weight:600}\
.facts{width:auto;margin:0}.facts th,.facts td{border:0;padding:2px 14px 2px 0;background:none}\
.nr{white-space:nowrap;font-weight:600}.soft{color:#5b6877}\
@media print{body{margin:0;font-size:11px;max-width:none}thead{display:table-header-group}tr{break-inside:avoid}}\
@page{margin:12mm}";

/// One file that needs nothing else and loads nothing. The rule at the top forbids scripts.
pub fn html(report: &Report) -> String {
    let title = escape(&report.title);
    let mut h = format!(
        "<!DOCTYPE html>\n<html>\n<head>\n<meta charset=\"utf-8\">\n\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\n\
         <meta name=\"viewport\" content=\"width=device-width\">\n<title>{title}</title>\n<style>{STYLE}</style>\n\
         </head>\n<body>\n<h1>{title}</h1>\n<table class=\"facts\">\n"
    );
    for (what, value) in &report.facts {
        let _ = writeln!(h, "<tr><th>{}</th><td>{}</td></tr>", escape(what), escape(value));
    }
    h.push_str("</table>\n");
    if !report.rows.is_empty() {
        h.push_str("<table>\n<thead><tr>");
        for head in &report.heads {
            let _ = write!(h, "<th>{}</th>", escape(head));
        }
        h.push_str("</tr></thead>\n<tbody>\n");
        for row in &report.rows {
            let _ = write!(
                h,
                "<tr><td class=\"nr\">{}</td><td>{}</td><td>{}</td><td>{}</td><td>",
                escape(&row.ip),
                escape(&row.name),
                escape(&row.kind),
                escape(&row.mac)
            );
            for port in &row.ports {
                let _ = write!(
                    h,
                    "<div><span class=\"nr\">{}/{}</span> {} <span class=\"soft\">{}</span></div>",
                    port.number,
                    port.proto,
                    escape(&port.service),
                    escape(&port.banner)
                );
            }
            let _ = writeln!(h, "</td><td class=\"soft\">{}</td></tr>", escape(&row.others));
        }
        h.push_str("</tbody>\n</table>\n");
    }
    for note in &report.notes {
        let _ = writeln!(h, "<p class=\"soft\">{}</p>", escape(note));
    }
    h.push_str("</body>\n</html>\n");
    h
}

/// Takes away the special meaning of characters, so that a name cannot become a link or a picture.
fn mark(text: &str) -> String {
    let mut out = String::new();
    for c in clean(text).chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '\\' | '`' | '*' | '_' | '[' | ']' | '>' | '|' | '~' | '#' | '!' | '$' => out.extend(['\\', c]),
            // Without this a web address turns into a link by itself, and an @ into a person.
            ':' if out.ends_with("http") || out.ends_with("https") => out.push_str("&#58;"),
            '@' => out.push_str("&#64;"),
            c => out.push(c),
        }
    }
    out
}

pub fn markdown(report: &Report) -> String {
    let mut m = format!("# {}\n\n", mark(&report.title));
    for (what, value) in &report.facts {
        let _ = writeln!(m, "- **{}:** {}", mark(what), mark(value));
    }
    if !report.rows.is_empty() {
        let heads: Vec<_> = report.heads.iter().map(|head| mark(head)).collect();
        let _ = write!(m, "\n| {} |\n|{}\n", heads.join(" | "), " --- |".repeat(heads.len()));
    }
    for row in &report.rows {
        let ports: Vec<_> = row.ports.iter().map(|port| mark(&port.text())).collect();
        let cells =
            [mark(&row.ip), mark(&row.name), mark(&row.kind), mark(&row.mac), ports.join("<br>"), mark(&row.others)];
        let _ = writeln!(m, "| {} |", cells.join(" | "));
    }
    for note in &report.notes {
        let _ = write!(m, "\n{}\n", mark(note));
    }
    m
}
