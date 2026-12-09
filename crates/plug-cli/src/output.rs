use crate::Result;
use serde_json::Value;
use std::io::{self, Write};

fn text(v: &Value) -> String {
    match v {
        Value::String(s) => s
            .chars()
            .map(|c| {
                if c.is_control() {
                    c.escape_default().to_string()
                } else {
                    c.to_string()
                }
            })
            .collect(),
        Value::Null => "—".into(),
        _ => v.to_string(),
    }
}

fn table(out: &mut impl Write, headers: &[String], rows: Vec<Vec<String>>) -> io::Result<()> {
    let widths: Vec<_> = headers
        .iter()
        .enumerate()
        .map(|(i, h)| {
            rows.iter()
                .map(|r| r[i].chars().count())
                .fold(h.len(), usize::max)
        })
        .collect();
    for row in std::iter::once(headers.to_vec()).chain(rows) {
        for (i, value) in row.iter().enumerate() {
            if i + 1 == row.len() {
                write!(out, "{value}")?;
            } else {
                write!(out, "{value:width$}  ", width = widths[i])?;
            }
        }
        writeln!(out)?;
    }
    Ok(())
}

fn human(out: &mut impl Write, value: &Value) -> io::Result<()> {
    if let Value::Array(rows) = value {
        if rows.is_empty() {
            writeln!(out, "No results.")?;
        } else if rows
            .iter()
            .all(|n| n["id"].is_string() && n["fields"].is_object())
        {
            let fields: Vec<_> = [
                "key",
                "legacy_id",
                "title",
                "name",
                "version",
                "environment",
                "state",
                "priority",
                "status",
                "surface_kind",
            ]
            .into_iter()
            .filter(|f| rows.iter().any(|n| n["fields"].get(f).is_some()))
            .collect();
            let mut headers = vec!["ID".into()];
            headers.extend(fields.iter().map(|k| k.to_uppercase()));
            let data = rows
                .iter()
                .map(|n| {
                    let mut r = vec![text(&n["id"])];
                    r.extend(fields.iter().map(|k| text(&n["fields"][k])));
                    r
                })
                .collect();
            table(out, &headers, data)?;
        } else if rows.iter().all(Value::is_object) {
            let keys = rows
                .iter()
                .flat_map(|r| r.as_object().unwrap().keys())
                .collect::<std::collections::BTreeSet<_>>();
            let headers = keys.iter().map(|k| k.to_uppercase()).collect::<Vec<_>>();
            table(
                out,
                &headers,
                rows.iter()
                    .map(|r| keys.iter().map(|k| text(&r[k])).collect())
                    .collect(),
            )?;
        } else {
            for row in rows {
                writeln!(out, "{}", text(row))?;
            }
        }
    } else if let Some(map) = value.as_object() {
        // A commit contains result records, and whoami contains an actor. Give these
        // their own tables so individual fields remain readable and easy to copy.
        let (sections, fields): (Vec<_>, Vec<_>) = map.iter().partition(|(_, v)| {
            v.is_object()
                || v.as_array()
                    .is_some_and(|items| items.iter().any(Value::is_object))
        });
        if !fields.is_empty() {
            table(
                out,
                &["FIELD".into(), "VALUE".into()],
                fields
                    .into_iter()
                    .map(|(key, value)| vec![key.clone(), text(value)])
                    .collect(),
            )?;
        }
        for (key, section) in sections {
            writeln!(out, "{key}")?;
            human(out, section)?;
        }
    } else {
        writeln!(out, "{}", text(value))?;
    }
    Ok(())
}

pub fn print(value: &Value, machine: bool) -> Result<()> {
    let mut out = io::stdout().lock();
    if machine {
        writeln!(out, "{value}")?;
    } else {
        human(&mut out, value)?;
    }
    out.flush()?;
    Ok(())
}
