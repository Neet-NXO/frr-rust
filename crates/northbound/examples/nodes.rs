//! Lists all data nodes, with types and defaults.
use yang5::schema::{SchemaNodeKind, SchemaPathFormat};
fn main() {
    let c = northbound::schema::get().context;
    for n in c.traverse() {
        let k = match n.kind() {
            SchemaNodeKind::Leaf => "leaf",
            SchemaNodeKind::LeafList => "leaf-list",
            SchemaNodeKind::List => "list",
            SchemaNodeKind::Container if !n.is_np_container() => "presence",
            _ => continue,
        };
        let t = n.leaf_type().map(|t| format!("{:?}{}", t.base_type(), t.typedef_name().map_or(String::new(), |n| format!("/{n}")))).unwrap_or_default();
        println!("{} {k} {} {t}{}{}", if n.is_config() { "rw" } else { "ro" }, n.path(SchemaPathFormat::DATA), n.default_value_canonical().ok().flatten().map(|d| format!(" ={d}")).unwrap_or_default(), if n.is_list_key() { " KEY" } else { "" });
    }
}
