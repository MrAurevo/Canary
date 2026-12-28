// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mr-Aurevo-X

//! Bait files: believable, valid documents whose content changes from one PC to another.

use std::collections::HashMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BaitKind {
    Txt,
    Docx,
    Xlsx,
    Pdf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    Fr,
    En,
}

/// Language of Windows, used for bait names and content.
pub fn windows_lang() -> Lang {
    lang_from_locale(sys_locale::get_locale().as_deref())
}

fn lang_from_locale(loc: Option<&str>) -> Lang {
    match loc {
        Some(l) if l.to_ascii_lowercase().starts_with("fr") => Lang::Fr,
        _ => Lang::En,
    }
}

/// The baits planted in each folder: one of each kind.
pub const BAIT_KINDS: [BaitKind; 3] = [BaitKind::Txt, BaitKind::Xlsx, BaitKind::Docx];

/// Names every Canary up to 0.1.1 used, on every PC. Replaced by `bait_name` when intact.
pub const LEGACY_NAMES: [(&str, BaitKind); 6] = [
    ("!Mots de passe.txt", BaitKind::Txt),
    ("_Comptes_2026.xlsx", BaitKind::Xlsx),
    ("0_Contrat_bail.docx", BaitKind::Docx),
    ("!Passwords.txt", BaitKind::Txt),
    ("_Accounts_2026.xlsx", BaitKind::Xlsx),
    ("0_Lease_agreement.docx", BaitKind::Docx),
];

pub fn is_legacy_name(name: &str) -> bool {
    LEGACY_NAMES
        .iter()
        .any(|(n, _)| n.eq_ignore_ascii_case(name))
}

/// Other names to try when a file of the user already has the first one.
pub const NAME_VARIANTS: u32 = 4;

/// Name of a bait: different on each PC (`seed`) and in each folder, so no fixed list of
/// names lets ransomware skip the traps, and always the same for one PC and folder, so lost
/// traps are found again. Starts with `!`, `0` or `_` so an alphabetical walk reaches it first.
pub fn bait_name(kind: BaitKind, lang: Lang, seed: &str, folder: &Path, variant: u32) -> String {
    let folder = folder.to_string_lossy().to_lowercase();
    let h = Sha256::digest(format!("{seed}|{folder}|{kind:?}|{variant}").as_bytes());
    let pick = |i: usize, list: &[&'static str]| list[h[i] as usize % list.len()];
    let stems: &[&'static str] = match (kind, lang) {
        (BaitKind::Txt, Lang::Fr) => &[
            "Mots de passe",
            "Mes mots de passe",
            "Codes perso",
            "Codes acces",
            "Identifiants",
            "Mes identifiants",
            "Acces comptes",
            "Liste mots de passe",
        ],
        (BaitKind::Txt, Lang::En) => &[
            "Passwords",
            "My passwords",
            "Logins",
            "My logins",
            "Account access",
            "Password list",
            "Personal codes",
            "Credentials",
        ],
        (BaitKind::Xlsx, Lang::Fr) => &[
            "Comptes",
            "Mes comptes",
            "Budget",
            "Budget maison",
            "Depenses",
            "Releve comptes",
            "Compte courant",
            "Finances",
        ],
        (BaitKind::Xlsx, Lang::En) => &[
            "Accounts",
            "My accounts",
            "Budget",
            "Home budget",
            "Expenses",
            "Bank statement",
            "Current account",
            "Finances",
        ],
        (_, Lang::Fr) => &[
            "Contrat bail",
            "Bail appartement",
            "Contrat location",
            "Bail signe",
            "Bail residence",
            "Location maison",
            "Contrat logement",
            "Bail",
        ],
        (_, Lang::En) => &[
            "Lease agreement",
            "Lease",
            "Rental contract",
            "Signed lease",
            "Apartment lease",
            "House rental",
            "Tenancy agreement",
            "Rental agreement",
        ],
    };
    let sep = pick(2, &[" ", "_", "-"]);
    let ext = match kind {
        BaitKind::Txt => "txt",
        BaitKind::Docx => "docx",
        BaitKind::Xlsx => "xlsx",
        BaitKind::Pdf => "pdf",
    };
    format!(
        "{}{}{}.{ext}",
        pick(0, &["!", "_", "0_", "!_", "00_", "__"]),
        pick(1, stems).replace(' ', sep),
        pick(
            3,
            &["", " 2025", " 2026", " final", " v2", " v3", " 2", " 1"]
        )
        .replace(' ', sep),
    )
}

/// Every name a trap of this folder may have had, newest naming first.
pub fn known_names(seed: &str, folder: &Path) -> Vec<(String, BaitKind)> {
    let mut v = vec![];
    for lang in [Lang::Fr, Lang::En] {
        for kind in BAIT_KINDS {
            for n in 0..NAME_VARIANTS {
                v.push((bait_name(kind, lang, seed, folder, n), kind));
            }
        }
    }
    v.extend(LEGACY_NAMES.map(|(n, k)| (n.to_string(), k)));
    v
}

/// Same Office document apart from its metadata? Some sync services rewrite the metadata of
/// the documents they carry; an encrypted or edited file never passes.
pub fn same_document(kind: BaitKind, ours: &[u8], theirs: &[u8]) -> bool {
    use std::io::Read;
    if !matches!(kind, BaitKind::Docx | BaitKind::Xlsx) {
        return false;
    }
    let parts = |bytes: &[u8]| -> Option<HashMap<String, Vec<u8>>> {
        let mut z = zip::ZipArchive::new(std::io::Cursor::new(bytes)).ok()?;
        let mut out = HashMap::new();
        for i in 0..z.len() {
            let f = z.by_index(i).ok()?;
            let name = f.name().ok()?.into_owned();
            let mut body = vec![];
            f.take(1 << 20).read_to_end(&mut body).ok()?;
            out.insert(name, body);
        }
        Some(out)
    };
    // The lists of parts change when metadata is added.
    let list = |n: &str| n == "[Content_Types].xml" || n.ends_with(".rels");
    let meta = |n: &str| n.starts_with("docProps/") || n.starts_with("customXml/");
    let (Some(a), Some(b)) = (parts(ours), parts(theirs)) else {
        return false;
    };
    a.iter()
        .all(|(n, body)| b.get(n).is_some_and(|x| list(n) || x == body))
        && b.keys().all(|n| a.contains_key(n) || list(n) || meta(n))
}

/// The same Office document with one more part.
#[cfg(test)]
pub fn with_part(doc: &[u8], name: &str) -> Vec<u8> {
    let mut z = zip::ZipWriter::new_append(std::io::Cursor::new(doc.to_vec())).unwrap();
    z.start_file(name, zip::write::SimpleFileOptions::default())
        .unwrap();
    std::io::Write::write_all(&mut z, b"<x/>").unwrap();
    z.finish().unwrap().into_inner()
}

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Rng(seed ^ 0x9E37_79B9_7F4A_7C15 | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn range(&mut self, lo: u64, hi: u64) -> u64 {
        lo + self.next() % (hi - lo + 1)
    }
    fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
        items[(self.next() % items.len() as u64) as usize]
    }
    fn secret(&mut self) -> String {
        const CH: &[u8] = b"abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!$#";
        (0..12)
            .map(|_| CH[(self.next() % CH.len() as u64) as usize] as char)
            .collect()
    }
}

/// Render a valid file of `kind`. Same seed → same bytes; another seed → other content.
pub fn render(kind: BaitKind, lang: Lang, seed: u64) -> Vec<u8> {
    let mut r = Rng::new(seed);
    match kind {
        BaitKind::Txt => passwords_txt(&mut r, lang).into_bytes(),
        BaitKind::Docx => docx(&lease_lines(&mut r, lang)),
        BaitKind::Xlsx => xlsx(&account_rows(&mut r, lang)),
        BaitKind::Pdf => pdf(&lease_lines(&mut r, lang)),
    }
}

fn passwords_txt(r: &mut Rng, lang: Lang) -> String {
    let services = [
        "Banque", "Impots", "Gmail", "Amazon", "Netflix", "Freebox", "Mutuelle", "PayPal", "Steam",
    ];
    let title = match lang {
        Lang::Fr => "Mots de passe (ne pas partager)",
        Lang::En => "Passwords (do not share)",
    };
    let (user, pass) = match lang {
        Lang::Fr => ("identifiant", "mot de passe"),
        Lang::En => ("login", "password"),
    };
    let mut s = format!("{title}\r\n\r\n");
    for _ in 0..r.range(6, 9) {
        let svc = r.pick(&services);
        let login = format!(
            "{}{}",
            r.pick(&["m.dupont", "julie.l", "admin", "famille", "perso"]),
            r.range(1, 99)
        );
        s.push_str(&format!(
            "{svc} : {user} {login} / {pass} {}\r\n",
            r.secret()
        ));
    }
    s
}

fn lease_lines(r: &mut Rng, lang: Lang) -> Vec<String> {
    let rent = r.range(640, 1480);
    let deposit = rent * 2;
    let day = r.range(1, 28);
    let month = r.range(1, 12);
    let city = r.pick(&["Bruxelles", "Liège", "Namur", "Charleroi", "Lille", "Lyon"]);
    match lang {
        Lang::Fr => vec![
            "CONTRAT DE BAIL DE RÉSIDENCE PRINCIPALE".into(),
            format!("Fait à {city}, le {day:02}/{month:02}/2026."),
            format!("Loyer mensuel : {rent},00 EUR, payable le 1er de chaque mois."),
            format!("Garantie locative : {deposit},00 EUR sur compte bloqué."),
            format!(
                "Durée : {} ans à compter de la prise d'effet.",
                r.range(3, 9)
            ),
            "Signatures du bailleur et du preneur précédées de la mention « lu et approuvé »."
                .into(),
        ],
        Lang::En => vec![
            "RESIDENTIAL LEASE AGREEMENT".into(),
            format!("Signed in {city} on {month:02}/{day:02}/2026."),
            format!("Monthly rent: EUR {rent}.00, due on the 1st of each month."),
            format!("Security deposit: EUR {deposit}.00 held in escrow."),
            format!("Term: {} years from the start date.", r.range(3, 9)),
            "Signed by the landlord and the tenant after reading.".into(),
        ],
    }
}

fn account_rows(r: &mut Rng, lang: Lang) -> Vec<(String, String, i64)> {
    let (head, labels): ((&str, &str, &str), &[&str]) = match lang {
        Lang::Fr => (
            ("Date", "Libellé", "Montant"),
            &[
                "Salaire",
                "Loyer",
                "Électricité",
                "Courses",
                "Assurance auto",
                "Épargne",
                "Remboursement prêt",
                "Internet",
            ],
        ),
        Lang::En => (
            ("Date", "Label", "Amount"),
            &[
                "Salary",
                "Rent",
                "Electricity",
                "Groceries",
                "Car insurance",
                "Savings",
                "Loan repayment",
                "Internet",
            ],
        ),
    };
    let mut rows = vec![(head.0.to_string(), head.1.to_string(), i64::MIN)];
    for _ in 0..r.range(14, 24) {
        let label = r.pick(labels);
        let amount = r.range(900, 320_000) as i64;
        let sign = if r.next().is_multiple_of(4) { 1 } else { -1 };
        rows.push((
            format!("2026-{:02}-{:02}", r.range(1, 12), r.range(1, 28)),
            label.to_string(),
            sign * amount,
        ));
    }
    rows
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn zip_files(files: &[(&str, String)]) -> Vec<u8> {
    use std::io::Write;
    let mut buf = std::io::Cursor::new(Vec::new());
    {
        let mut z = zip::ZipWriter::new(&mut buf);
        let opt = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for (name, body) in files {
            z.start_file(*name, opt).expect("zip entry");
            z.write_all(body.as_bytes()).expect("zip write");
        }
        z.finish().expect("zip finish");
    }
    buf.into_inner()
}

const XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>"#;

fn docx(lines: &[String]) -> Vec<u8> {
    let paras: String = lines
        .iter()
        .map(|l| {
            format!(
                "<w:p><w:r><w:t xml:space=\"preserve\">{}</w:t></w:r></w:p>",
                esc(l)
            )
        })
        .collect();
    zip_files(&[
        ("[Content_Types].xml", format!("{XML}<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/></Types>")),
        ("_rels/.rels", format!("{XML}<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/></Relationships>")),
        ("word/document.xml", format!("{XML}<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body>{paras}</w:body></w:document>")),
    ])
}

fn xlsx(rows: &[(String, String, i64)]) -> Vec<u8> {
    let mut sheet = String::new();
    for (i, (d, l, a)) in rows.iter().enumerate() {
        let n = i + 1;
        let c = if *a == i64::MIN {
            format!(
                "<c r=\"C{n}\" t=\"inlineStr\"><is><t>{}</t></is></c>",
                if l == "Label" { "Amount" } else { "Montant" }
            )
        } else {
            format!(
                "<c r=\"C{n}\"><v>{}.{:02}</v></c>",
                a / 100,
                (a % 100).abs()
            )
        };
        sheet.push_str(&format!(
            "<row r=\"{n}\"><c r=\"A{n}\" t=\"inlineStr\"><is><t>{}</t></is></c><c r=\"B{n}\" t=\"inlineStr\"><is><t>{}</t></is></c>{c}</row>",
            esc(d), esc(l)
        ));
    }
    zip_files(&[
        ("[Content_Types].xml", format!("{XML}<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/><Override PartName=\"/xl/worksheets/sheet1.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/></Types>")),
        ("_rels/.rels", format!("{XML}<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"xl/workbook.xml\"/></Relationships>")),
        ("xl/workbook.xml", format!("{XML}<workbook xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\"><sheets><sheet name=\"2026\" sheetId=\"1\" r:id=\"rId1\"/></sheets></workbook>")),
        ("xl/_rels/workbook.xml.rels", format!("{XML}<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet1.xml\"/></Relationships>")),
        ("xl/worksheets/sheet1.xml", format!("{XML}<worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"><sheetData>{sheet}</sheetData></worksheet>")),
    ])
}

fn pdf(lines: &[String]) -> Vec<u8> {
    // Latin-1 text with the standard Helvetica font; non-Latin-1 chars become '?'.
    let pdf_str = |s: &str| -> Vec<u8> {
        let mut o = vec![b'('];
        for ch in s.chars() {
            let b = if (ch as u32) < 256 {
                ch as u32 as u8
            } else {
                b'?'
            };
            if matches!(b, b'(' | b')' | b'\\') {
                o.push(b'\\');
            }
            o.push(b);
        }
        o.push(b')');
        o
    };
    let mut stream = b"BT /F1 12 Tf 72 760 Td 16 TL\n".to_vec();
    for l in lines {
        stream.extend(pdf_str(l));
        stream.extend(b" Tj T*\n");
    }
    stream.extend(b"ET");
    let objs: Vec<Vec<u8>> = vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>".to_vec(),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".to_vec(),
        [format!("<< /Length {} >>\nstream\n", stream.len()).into_bytes(), stream, b"\nendstream".to_vec()].concat(),
    ];
    let mut out = b"%PDF-1.4\n".to_vec();
    let mut offsets = Vec::new();
    for (i, o) in objs.iter().enumerate() {
        offsets.push(out.len());
        out.extend(format!("{} 0 obj\n", i + 1).into_bytes());
        out.extend(o);
        out.extend(b"\nendobj\n");
    }
    let xref = out.len();
    out.extend(format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).into_bytes());
    for off in offsets {
        out.extend(format!("{off:010} 00000 n \n").into_bytes());
    }
    out.extend(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
            objs.len() + 1
        )
        .into_bytes(),
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    const KINDS: [BaitKind; 4] = [BaitKind::Txt, BaitKind::Docx, BaitKind::Xlsx, BaitKind::Pdf];

    fn names(bytes: &[u8]) -> Vec<String> {
        let z = zip::ZipArchive::new(Cursor::new(bytes.to_vec())).expect("valid zip");
        z.file_names()
            .filter_map(|n| n.ok())
            .map(|n| n.to_string())
            .collect()
    }

    #[test]
    fn docx_xlsx_are_valid_zips() {
        for lang in [Lang::Fr, Lang::En] {
            let d = names(&render(BaitKind::Docx, lang, 7));
            assert!(d.contains(&"[Content_Types].xml".to_string()));
            assert!(d.contains(&"word/document.xml".to_string()));
            let x = names(&render(BaitKind::Xlsx, lang, 7));
            assert!(x.contains(&"[Content_Types].xml".to_string()));
            assert!(x.contains(&"xl/workbook.xml".to_string()));
        }
    }

    #[test]
    fn pdf_has_header_and_eof() {
        let p = render(BaitKind::Pdf, Lang::Fr, 3);
        assert!(p.starts_with(b"%PDF-1."));
        assert!(p.ends_with(b"%%EOF\n"));
    }

    #[test]
    fn content_varies_with_seed() {
        for k in KINDS {
            for l in [Lang::Fr, Lang::En] {
                assert_ne!(render(k, l, 1), render(k, l, 2), "{k:?} {l:?}");
                assert_eq!(render(k, l, 5), render(k, l, 5));
            }
        }
    }

    #[test]
    fn names_sort_first_and_suit_windows() {
        for lang in [Lang::Fr, Lang::En] {
            for kind in BAIT_KINDS {
                for i in 0..200 {
                    let n = bait_name(kind, lang, &format!("pc{i}"), Path::new(r"C:\Docs"), 0);
                    assert!("!0_".contains(n.chars().next().unwrap()), "{n}");
                    assert!(
                        n.chars()
                            .all(|c| c.is_ascii_alphanumeric() || "!_-. ".contains(c)),
                        "{n}"
                    );
                }
            }
        }
    }

    #[test]
    fn names_differ_between_pcs_and_stay_stable_on_one() {
        let name =
            |seed: &str, dir: &str| bait_name(BaitKind::Txt, Lang::Fr, seed, Path::new(dir), 0);
        assert_eq!(name("pc1", r"C:\Docs"), name("pc1", r"c:\docs"));
        let all: std::collections::HashSet<String> = (0..200)
            .map(|i| name(&format!("pc{i}"), r"C:\Docs"))
            .collect();
        assert!(all.len() > 100, "only {} names", all.len());
    }

    #[test]
    fn same_document_ignores_metadata_only() {
        let ours = render(BaitKind::Docx, Lang::Fr, 1);
        let tagged = with_part(&ours, "docProps/custom.xml");
        assert_ne!(tagged, ours);
        assert!(same_document(BaitKind::Docx, &ours, &tagged));
        let other = render(BaitKind::Docx, Lang::Fr, 2);
        assert!(!same_document(BaitKind::Docx, &ours, &other));
        assert!(!same_document(BaitKind::Docx, &ours, b"ENCRYPTED"));
        let macros = with_part(&ours, "word/vbaProject.bin");
        assert!(!same_document(BaitKind::Docx, &ours, &macros));
        assert!(!same_document(BaitKind::Txt, b"a", b"a"));
    }

    #[test]
    fn locale_mapping() {
        assert_eq!(lang_from_locale(Some("fr-BE")), Lang::Fr);
        assert_eq!(lang_from_locale(Some("en-US")), Lang::En);
        assert_eq!(lang_from_locale(None), Lang::En);
    }

    #[test]
    #[ignore]
    fn write_samples() {
        let dir = std::env::temp_dir().join("canary-samples");
        std::fs::create_dir_all(&dir).unwrap();
        for l in [Lang::Fr, Lang::En] {
            for (n, k) in LEGACY_NAMES {
                std::fs::write(dir.join(n), render(k, l, 42)).unwrap();
            }
        }
        std::fs::write(dir.join("sample.pdf"), render(BaitKind::Pdf, Lang::Fr, 42)).unwrap();
        println!("samples in {}", dir.display());
    }
}
