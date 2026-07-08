pub mod lexer;
pub mod parser;

pub use parser::{parse_zone_file, parse_zone_str, ParsedZone, ZoneFileError};
