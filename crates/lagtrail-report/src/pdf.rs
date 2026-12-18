//! The PDF report through Typst as a library (risk R7, ADR 023 §3).
//!
//! - **Offline:** the Typst "world" below serves exactly two files, the template and the
//!   document as JSON. It has no package manager, no file system and no network: anything else
//!   the template asked for would fail.
//! - **Fonts:** Libertinus Serif (regular, bold, italic) and DejaVu Sans Mono are compiled in
//!   (`fonts/`, OFL and the DejaVu licence). Both cover Polish. No system font is read, so a
//!   report looks the same on every computer.
//! - **No date or author** in the PDF's metadata; the creator is the app.

use std::sync::OnceLock;

use typst::diag::{FileError, FileResult};
use typst::foundations::{Bytes, Datetime, Duration, Smart};
use typst::syntax::{FileId, RootedPath, Source, VirtualPath, VirtualRoot};
use typst::text::{Font, FontBook};
use typst::utils::LazyHash;
use typst::{Library, LibraryExt, World};
use typst_layout::PagedDocument;

use crate::document::Document;

const TEMPLATE: &str = include_str!("report.typ");

const FONT_FILES: [&[u8]; 4] = [
    include_bytes!("../fonts/LibertinusSerif-Regular.otf"),
    include_bytes!("../fonts/LibertinusSerif-Bold.otf"),
    include_bytes!("../fonts/LibertinusSerif-Italic.otf"),
    include_bytes!("../fonts/DejaVuSansMono.ttf"),
];

struct Fonts {
    book: LazyHash<FontBook>,
    fonts: Vec<Font>,
}

fn fonts() -> &'static Fonts {
    static FONTS: OnceLock<Fonts> = OnceLock::new();
    FONTS.get_or_init(|| {
        let fonts: Vec<Font> = FONT_FILES
            .iter()
            .flat_map(|data| Font::iter(Bytes::new(*data)))
            .collect();
        Fonts {
            book: LazyHash::new(FontBook::from_fonts(&fonts)),
            fonts,
        }
    })
}

fn file_id(path: &str) -> FileId {
    let path = VirtualPath::new(path).expect("a valid virtual path");
    RootedPath::new(VirtualRoot::Project, path).intern()
}

struct ReportWorld {
    library: LazyHash<Library>,
    main: Source,
    data_id: FileId,
    data: Bytes,
}

impl World for ReportWorld {
    fn library(&self) -> &LazyHash<Library> {
        &self.library
    }

    fn book(&self) -> &LazyHash<FontBook> {
        &fonts().book
    }

    fn main(&self) -> FileId {
        self.main.id()
    }

    fn source(&self, id: FileId) -> FileResult<Source> {
        if id == self.main.id() {
            Ok(self.main.clone())
        } else {
            Err(FileError::AccessDenied)
        }
    }

    fn file(&self, id: FileId) -> FileResult<Bytes> {
        if id == self.data_id {
            Ok(self.data.clone())
        } else {
            Err(FileError::AccessDenied)
        }
    }

    fn font(&self, index: usize) -> Option<Font> {
        fonts().fonts.get(index).cloned()
    }

    fn today(&self, _offset: Option<Duration>) -> Option<Datetime> {
        None
    }
}

/// Why a PDF could not be made (a bug in the template; the message is technical).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PdfError(pub String);

impl std::fmt::Display for PdfError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PdfError {}

fn diagnostics(errors: &[typst::diag::SourceDiagnostic]) -> PdfError {
    PdfError(
        errors
            .iter()
            .map(|e| e.message.to_string())
            .collect::<Vec<_>>()
            .join("; "),
    )
}

/// The document as a PDF.
pub fn pdf(doc: &Document) -> Result<Vec<u8>, PdfError> {
    compile(doc).0
}

/// The PDF and Typst's warnings (a missing glyph or font shows up here).
pub(crate) fn compile(doc: &Document) -> (Result<Vec<u8>, PdfError>, Vec<String>) {
    let data = match serde_json::to_vec(doc) {
        Ok(d) => d,
        Err(e) => return (Err(PdfError(e.to_string())), Vec::new()),
    };
    let world = ReportWorld {
        library: LazyHash::new(Library::default()),
        main: Source::new(file_id("/report.typ"), TEMPLATE.to_owned()),
        data_id: file_id("/report.json"),
        data: Bytes::new(data),
    };
    let compiled = typst::compile::<PagedDocument>(&world);
    let warnings = compiled
        .warnings
        .iter()
        .map(|w| w.message.to_string())
        .collect();
    let result = compiled
        .output
        .map_err(|e| diagnostics(&e))
        .and_then(|paged| {
            let options = typst_pdf::PdfOptions {
                creator: Smart::Custom(Some("Lagtrail".into())),
                timestamp: None,
                ..typst_pdf::PdfOptions::default()
            };
            typst_pdf::pdf(&paged, &options).map_err(|e| diagnostics(&e))
        });
    (result, warnings)
}
