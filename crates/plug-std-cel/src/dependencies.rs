//! Find reads of the current node in the expanded CEL AST. Historical reads
//! (`before.fields.x`) never depend on a mutation. Treat a dynamic field index
//! or a use of the whole fields map as a read of every computed field.
use std::collections::BTreeSet;

use cel::IdedExpr;
use cel::common::ast::{EntryExpr, Expr, LiteralValue, MapExpr, StructExpr, operators};

pub(crate) fn reads(expr: &IdedExpr, fields: &BTreeSet<String>) -> BTreeSet<String> {
    let mut reads = BTreeSet::new();
    visit(expr, false, fields, &mut reads);
    reads
}

fn is_node(expr: &IdedExpr, shadowed: bool) -> bool {
    matches!(&expr.expr, Expr::Ident(v) if v == ".node" || (!shadowed && v == "node"))
}

// base, literal key (if known), index expression (if evaluated)
fn selection(expr: &IdedExpr) -> Option<(&IdedExpr, Option<&str>, Option<&IdedExpr>)> {
    match &expr.expr {
        Expr::Select(s) => Some((&s.operand, Some(&s.field), None)),
        Expr::Call(c)
            if matches!(
                c.func_name.as_str(),
                operators::INDEX | operators::OPT_INDEX | operators::OPT_SELECT
            ) =>
        {
            let [base, key] = c.args.as_slice() else {
                return None;
            };
            let literal = match &key.expr {
                Expr::Literal(LiteralValue::String(s)) => Some(s.inner()),
                _ => None,
            };
            Some((base, literal, Some(key)))
        }
        _ => None,
    }
}

fn visit(expr: &IdedExpr, shadowed: bool, fields: &BTreeSet<String>, reads: &mut BTreeSet<String>) {
    if let Some((base, key, index)) = selection(expr) {
        if let Some(index) = index {
            visit(index, shadowed, fields, reads);
        }
        if let Some((node, Some("fields"), _)) = selection(base)
            && is_node(node, shadowed)
        {
            if let Some(key) = key {
                if fields.contains(key) {
                    reads.insert(key.into());
                }
            } else {
                reads.extend(fields.iter().cloned());
            }
        } else if is_node(base, shadowed) {
            if key.is_none() || key == Some("fields") {
                reads.extend(fields.iter().cloned());
            }
        } else {
            visit(base, shadowed, fields, reads);
        }
        return;
    }

    let mut child = |e: &IdedExpr| visit(e, shadowed, fields, reads);
    match &expr.expr {
        Expr::Ident(_) if is_node(expr, shadowed) => reads.extend(fields.iter().cloned()),
        Expr::Call(c) => {
            if let Some(t) = &c.target {
                child(t);
            }
            c.args.iter().for_each(child);
        }
        Expr::Comprehension(c) => {
            child(&c.iter_range);
            child(&c.accu_init);
            let result_scope = shadowed || c.accu_var == "node";
            let loop_scope =
                result_scope || c.iter_var == "node" || c.iter_var2.as_deref() == Some("node");
            visit(&c.loop_cond, loop_scope, fields, reads);
            visit(&c.loop_step, loop_scope, fields, reads);
            visit(&c.result, result_scope, fields, reads);
        }
        Expr::List(l) => l.elements.iter().for_each(child),
        Expr::Map(MapExpr { entries }) | Expr::Struct(StructExpr { entries, .. }) => {
            for entry in entries {
                match &entry.expr {
                    EntryExpr::MapEntry(e) => {
                        child(&e.key);
                        child(&e.value);
                    }
                    EntryExpr::StructField(f) => child(&f.value),
                }
            }
        }
        Expr::Select(_) | Expr::Ident(_) | Expr::Literal(_) | Expr::Unspecified => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_fields_through_selectors_indexes_macros_and_nested_maps() {
        let fields = ["a", "b", "c"].map(String::from).into();
        let expr = crate::evaluator::compile(
            "{'node.fields.c': [1].map(x, node['fields']['a'] + x), 'k': has(node.fields.b) && before.fields.c}"
        ).unwrap();
        assert_eq!(
            reads(expr.program.expression(), &fields),
            ["a", "b"].map(String::from).into()
        );
        let shadowed = crate::evaluator::compile("[1].map(node, node.fields.c)").unwrap();
        assert!(reads(shadowed.program.expression(), &fields).is_empty());
        let dynamic = crate::evaluator::compile("node.fields[params.key]").unwrap();
        assert_eq!(reads(dynamic.program.expression(), &fields), fields);
    }
}
