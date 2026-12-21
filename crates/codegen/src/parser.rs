//! `winnow`-based parser for `.sidl` interface data definitions.

use crate::schema::{
    CodegenError, EnumVariant, Primitive, RawField, RawTypeDef, RawTypeRef, RawUnionVariant,
};
use std::fmt;
use winnow::combinator::{alt, cut_err, eof, opt, preceded, repeat, terminated};
use winnow::error::{ContextError, ErrMode, FromExternalError, StrContext, StrContextValue};
use winnow::stream::Stream;
use winnow::token::{one_of, take_till, take_while};
use winnow::{ModalResult, Parser};

/// Parse one or more `.sidl` type declarations into raw schema definitions.
pub fn parse_sidl_schema(source: &str) -> Result<Vec<RawTypeDef>, CodegenError> {
    parse_file.parse(source).map_err(|err| {
        let offset = err.offset().min(source.len());
        let (line, column) = line_and_column(source, offset);
        let detail = err.inner().to_string();
        let message = if detail.trim().is_empty() {
            "unexpected syntax".to_string()
        } else {
            detail.trim().to_string()
        };
        CodegenError::SchemaParse {
            line,
            column,
            message,
        }
    })
}

fn line_and_column(source: &str, byte_offset: usize) -> (usize, usize) {
    let prefix = &source[..byte_offset];
    let line = 1 + prefix.bytes().filter(|&b| b == b'\n').count();
    let line_start = prefix.rfind('\n').map_or(0, |i| i + 1);
    let column = 1 + prefix[line_start..].chars().count();
    (line, column)
}

#[derive(Debug)]
struct ParseMsg(String);

impl fmt::Display for ParseMsg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ParseMsg {}

fn cut_msg(input: &&str, msg: impl Into<String>) -> ErrMode<ContextError> {
    ErrMode::Cut(ContextError::from_external_error(
        input,
        ParseMsg(msg.into()),
    ))
}

fn is_keyword(word: &str) -> bool {
    matches!(
        word,
        "enum"
            | "struct"
            | "union"
            | "optional"
            | "bool"
            | "uint8"
            | "uint16"
            | "uint32"
            | "uint64"
            | "int8"
            | "int16"
            | "int32"
            | "int64"
            | "float32"
            | "float64"
            | "string"
            | "bytes"
    )
}

fn ws(input: &mut &str) -> ModalResult<()> {
    loop {
        let _ =
            take_while(0.., |c: char| matches!(c, ' ' | '\t' | '\r' | '\n')).parse_next(input)?;
        if input.starts_with("//") {
            let _ = take_till(0.., '\n').parse_next(input)?;
        } else if input.starts_with("/*") {
            let rest = &input[2..];
            let Some(end) = rest.find("*/") else {
                return Err(cut_msg(input, "unterminated block comment"));
            };
            *input = &rest[end + 2..];
        } else {
            return Ok(());
        }
    }
}

fn lex<'a, O>(
    mut inner: impl Parser<&'a str, O, ErrMode<ContextError>>,
) -> impl Parser<&'a str, O, ErrMode<ContextError>> {
    move |input: &mut &'a str| {
        ws.parse_next(input)?;
        inner.parse_next(input)
    }
}

fn tok_char<'a>(ch: char, desc: &'static str) -> impl Parser<&'a str, char, ErrMode<ContextError>> {
    lex(ch).context(StrContext::Expected(StrContextValue::Description(desc)))
}

fn raw_ident<'a>(input: &mut &'a str) -> ModalResult<&'a str> {
    ws.parse_next(input)?;
    (
        one_of(|c: char| c.is_ascii_alphabetic() || c == '_'),
        take_while(0.., |c: char| c.is_ascii_alphanumeric() || c == '_'),
    )
        .take()
        .parse_next(input)
}

fn keyword<'a>(kw: &'static str) -> impl Parser<&'a str, &'a str, ErrMode<ContextError>> {
    raw_ident
        .verify(move |w: &str| w == kw)
        .context(StrContext::Expected(StrContextValue::StringLiteral(kw)))
}

fn non_kw_ident(role: &'static str) -> impl for<'a> Parser<&'a str, String, ErrMode<ContextError>> {
    move |input: &mut &str| {
        ws.parse_next(input)?;
        let cp = input.checkpoint();
        let word = raw_ident
            .context(StrContext::Expected(StrContextValue::Description(role)))
            .parse_next(input)?;
        if is_keyword(word) {
            input.reset(&cp);
            return Err(cut_msg(
                input,
                format!("keyword `{word}` cannot be used as {role}"),
            ));
        }
        Ok(word.to_string())
    }
}

fn int_lit_str<'a>(input: &mut &'a str) -> ModalResult<&'a str> {
    ws.parse_next(input)?;
    let lit = if input.starts_with("0x") || input.starts_with("0X") {
        let hex_cp = input.checkpoint();
        let raw = preceded(
            alt(("0x", "0X")),
            cut_err(
                take_while(1.., |c: char| c.is_ascii_hexdigit() || c == '_').context(
                    StrContext::Expected(StrContextValue::Description("hex digits")),
                ),
            ),
        )
        .take()
        .parse_next(input)?;
        if !raw[2..].chars().any(|c| c.is_ascii_hexdigit()) {
            input.reset(&hex_cp);
            return Err(cut_msg(input, "expected hex digits after `0x`"));
        }
        raw
    } else {
        (
            one_of('0'..='9'),
            take_while(0.., |c: char| c.is_ascii_digit() || c == '_'),
        )
            .take()
            .parse_next(input)?
    };
    if input
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Err(cut_msg(input, format!("invalid integer literal `{lit}`")));
    }
    Ok(lit)
}

fn parse_radix_u128(raw: &str) -> Option<u128> {
    let cleaned: String = raw.chars().filter(|&c| c != '_').collect();
    if let Some(hex) = cleaned
        .strip_prefix("0x")
        .or_else(|| cleaned.strip_prefix("0X"))
    {
        u128::from_str_radix(hex, 16).ok()
    } else {
        cleaned.parse::<u128>().ok()
    }
}

fn parse_u64(input: &mut &str) -> ModalResult<u64> {
    ws.parse_next(input)?;
    let cp = input.checkpoint();
    let raw = int_lit_str
        .context(StrContext::Expected(StrContextValue::Description(
            "unsigned integer literal",
        )))
        .parse_next(input)?;
    let Some(val) = parse_radix_u128(raw).and_then(|v| u64::try_from(v).ok()) else {
        input.reset(&cp);
        return Err(cut_msg(input, format!("invalid u64 integer `{raw}`")));
    };
    Ok(val)
}

fn parse_i128(input: &mut &str) -> ModalResult<i128> {
    ws.parse_next(input)?;
    let negative = opt(tok_char('-', "`-`")).parse_next(input)?.is_some();
    ws.parse_next(input)?;
    let cp = input.checkpoint();
    let raw = cut_err(
        int_lit_str.context(StrContext::Expected(StrContextValue::Description(
            "integer literal",
        ))),
    )
    .parse_next(input)?;
    let Some(mag) = parse_radix_u128(raw) else {
        input.reset(&cp);
        return Err(cut_msg(input, format!("invalid integer literal `{raw}`")));
    };
    if negative {
        if mag == (i128::MAX as u128) + 1 {
            Ok(i128::MIN)
        } else if mag <= i128::MAX as u128 {
            Ok(-(mag as i128))
        } else {
            input.reset(&cp);
            Err(cut_msg(
                input,
                format!("integer literal `-{raw}` out of range"),
            ))
        }
    } else {
        i128::try_from(mag).map_err(|_| {
            input.reset(&cp);
            cut_msg(input, format!("integer literal `{raw}` out of range"))
        })
    }
}

fn parse_file(input: &mut &str) -> ModalResult<Vec<RawTypeDef>> {
    let decl = terminated(alt((parse_enum, parse_struct, parse_union)), opt(lex(';')));
    let defs: Vec<RawTypeDef> = repeat(0.., decl).parse_next(input)?;
    ws.parse_next(input)?;
    if !input.is_empty() {
        return Err(cut_msg(
            input,
            "expected `enum`, `struct`, or `union` declaration",
        ));
    }
    eof.parse_next(input)?;
    Ok(defs)
}

fn parse_enum(input: &mut &str) -> ModalResult<RawTypeDef> {
    let decl_cp = input.checkpoint();
    keyword("enum").parse_next(input)?;
    let name = cut_err(non_kw_ident("enum name")).parse_next(input)?;
    let repr = opt(preceded(tok_char(':', "`:`"), cut_err(parse_enum_repr))).parse_next(input)?;

    cut_err(tok_char('{', "`{`")).parse_next(input)?;
    let mut variants = Vec::new();
    let mut next_val: i128 = 0;
    loop {
        ws.parse_next(input)?;
        if opt('}').parse_next(input)?.is_some() {
            break;
        }
        if input.is_empty() {
            return Err(cut_msg(input, format!("unclosed enum `{name}`")));
        }
        let v_cp = input.checkpoint();
        let vname = cut_err(non_kw_ident("enum variant name")).parse_next(input)?;
        let value = match opt(preceded(tok_char('=', "`=`"), parse_i128)).parse_next(input)? {
            Some(v) => v,
            None => next_val,
        };
        next_val = value.checked_add(1).ok_or_else(|| {
            input.reset(&v_cp);
            cut_msg(input, format!("enum `{name}` discriminant overflow"))
        })?;
        variants.push(EnumVariant { name: vname, value });
        ws.parse_next(input)?;
        if opt(',').parse_next(input)?.is_none() {
            cut_err(tok_char('}', "`,` or `}`")).parse_next(input)?;
            break;
        }
    }
    if variants.is_empty() {
        input.reset(&decl_cp);
        return Err(cut_msg(
            input,
            format!("enum `{name}` must have at least one variant"),
        ));
    }
    Ok(RawTypeDef::Enum {
        name,
        repr,
        variants,
    })
}

fn parse_enum_repr(input: &mut &str) -> ModalResult<Primitive> {
    ws.parse_next(input)?;
    let cp = input.checkpoint();
    let word = raw_ident
        .context(StrContext::Expected(StrContextValue::Description(
            "unsigned integer representation type",
        )))
        .parse_next(input)?;
    Primitive::from_sidl_ident(word)
        .filter(|p| p.is_unsigned())
        .ok_or_else(|| {
            input.reset(&cp);
            cut_msg(
                input,
                format!(
                    "invalid enum representation type `{word}` (expected uint8, uint16, uint32, or uint64)"
                ),
            )
        })
}

fn parse_struct(input: &mut &str) -> ModalResult<RawTypeDef> {
    keyword("struct").parse_next(input)?;
    let name = cut_err(non_kw_ident("struct name")).parse_next(input)?;
    cut_err(tok_char('{', "`{`")).parse_next(input)?;

    let mut fields = Vec::new();
    let mut tlv_mode: Option<bool> = None;
    loop {
        ws.parse_next(input)?;
        if opt('}').parse_next(input)?.is_some() {
            break;
        }
        if input.is_empty() {
            return Err(cut_msg(input, format!("unclosed struct `{name}`")));
        }

        let field_cp = input.checkpoint();
        let data_id =
            match opt((parse_u64, tok_char(':', "`:` after field Data ID"))).parse_next(input)? {
                Some((raw_id, _)) => {
                    let id = u16::try_from(raw_id)
                        .ok()
                        .filter(|&v| v <= 0x0FFF)
                        .ok_or_else(|| {
                            input.reset(&field_cp);
                            cut_msg(
                                input,
                                format!("TLV Data ID {raw_id} exceeds 12-bit max 4095"),
                            )
                        })?;
                    Some(id)
                }
                None => None,
            };

        let is_numbered = data_id.is_some();
        match tlv_mode {
            None => tlv_mode = Some(is_numbered),
            Some(expected) if expected != is_numbered => {
                input.reset(&field_cp);
                return Err(cut_msg(
                    input,
                    format!("struct `{name}` cannot mix numbered TLV fields and unnumbered fields"),
                ));
            }
            _ => {}
        }

        let opt_cp = input.checkpoint();
        let optional = opt(keyword("optional")).parse_next(input)?.is_some();
        if optional && data_id.is_none() {
            input.reset(&opt_cp);
            return Err(cut_msg(
                input,
                format!(
                    "`optional` field in struct `{name}` requires a TLV Data ID (e.g. `1: optional ...`)"
                ),
            ));
        }

        let ty = cut_err(parse_type).parse_next(input)?;
        let fname = cut_err(non_kw_ident("field name")).parse_next(input)?;
        cut_err(tok_char(';', "`;`")).parse_next(input)?;
        fields.push(RawField {
            name: fname,
            data_id,
            optional,
            ty,
        });
    }

    Ok(RawTypeDef::Struct { name, fields })
}

fn parse_union(input: &mut &str) -> ModalResult<RawTypeDef> {
    let decl_cp = input.checkpoint();
    keyword("union").parse_next(input)?;
    let name = cut_err(non_kw_ident("union name")).parse_next(input)?;
    cut_err(tok_char('{', "`{`")).parse_next(input)?;

    let mut variants = Vec::new();
    let mut next_sel: u32 = 1;
    loop {
        ws.parse_next(input)?;
        if opt('}').parse_next(input)?.is_some() {
            break;
        }
        if input.is_empty() {
            return Err(cut_msg(input, format!("unclosed union `{name}`")));
        }

        let case_cp = input.checkpoint();
        let selector = match opt((parse_u64, tok_char(':', "`:`"))).parse_next(input)? {
            Some((raw, _)) => u32::try_from(raw).map_err(|_| {
                input.reset(&case_cp);
                cut_msg(input, format!("union selector {raw} exceeds u32"))
            })?,
            None => next_sel,
        };
        next_sel = selector.checked_add(1).ok_or_else(|| {
            input.reset(&case_cp);
            cut_msg(input, format!("union `{name}` selector overflow"))
        })?;

        let ty = cut_err(parse_type).parse_next(input)?;
        let vname = cut_err(non_kw_ident("union variant name")).parse_next(input)?;
        cut_err(tok_char(';', "`;`")).parse_next(input)?;
        variants.push(RawUnionVariant {
            name: vname,
            selector,
            ty,
        });
    }

    if variants.is_empty() {
        input.reset(&decl_cp);
        return Err(cut_msg(
            input,
            format!("union `{name}` must have at least one variant"),
        ));
    }
    Ok(RawTypeDef::Union { name, variants })
}

fn parse_type(input: &mut &str) -> ModalResult<RawTypeRef> {
    ws.parse_next(input)?;
    let cp = input.checkpoint();
    let word = raw_ident
        .context(StrContext::Expected(StrContextValue::Description(
            "type name",
        )))
        .parse_next(input)?;

    let mut ty = if word == "string" {
        if opt(tok_char('<', "`<`")).parse_next(input)?.is_some() {
            ws.parse_next(input)?;
            let len_cp = input.checkpoint();
            let raw_len = cut_err(parse_u64).parse_next(input)?;
            let len = usize::try_from(raw_len)
                .ok()
                .filter(|&n| n > 0)
                .ok_or_else(|| {
                    input.reset(&len_cp);
                    cut_msg(input, "fixed string byte length must be > 0")
                })?;
            cut_err(tok_char('>', "`>`")).parse_next(input)?;
            RawTypeRef::FixedString(len)
        } else {
            RawTypeRef::String
        }
    } else if word == "bytes" {
        RawTypeRef::Vec(Box::new(RawTypeRef::Primitive(Primitive::U8)))
    } else if let Some(p) = Primitive::from_sidl_ident(word) {
        RawTypeRef::Primitive(p)
    } else if is_keyword(word) {
        input.reset(&cp);
        return Err(cut_msg(
            input,
            format!("unexpected keyword `{word}` in type position"),
        ));
    } else {
        RawTypeRef::Named(word.to_string())
    };

    while opt(tok_char('[', "`[`")).parse_next(input)?.is_some() {
        ws.parse_next(input)?;
        if opt(']').parse_next(input)?.is_some() {
            ty = RawTypeRef::Vec(Box::new(ty));
        } else {
            let len_cp = input.checkpoint();
            let raw_len = cut_err(parse_u64).parse_next(input)?;
            let len = usize::try_from(raw_len)
                .ok()
                .filter(|&n| n > 0)
                .ok_or_else(|| {
                    input.reset(&len_cp);
                    cut_msg(input, "fixed array length must be > 0")
                })?;
            cut_err(tok_char(']', "`]`")).parse_next(input)?;
            ty = RawTypeRef::Array(Box::new(ty), len);
        }
    }

    Ok(ty)
}
