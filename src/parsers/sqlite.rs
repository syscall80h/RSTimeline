//! SQLite databases.
//!
//! The plugins are defined in `data/sqlite.yaml`, values that need more than a
//! simple conversion are handled by the functions in `sqlite_hooks`.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::{BuildHasher, BuildHasherDefault};
use std::rc::Rc;
use std::sync::OnceLock;

use rusqlite::types::ValueRef;
use rusqlite::Connection;
use rustc_hash::FxHasher;
use serde::Deserialize;

use super::sqlite_hooks::{hook, Hook};
use crate::datetime::{parse_iso8601, Dt, Kind};
use crate::engine::{Ctx, Error, Result};
use crate::sqlite::{apply_wal, open_bytes};
use crate::value::{intern, EventData, Value};

#[derive(Clone, Copy, Debug)]
enum Conversion {
    None,
    Bool,
    Int,
    NonEmpty,
    Cocoa,
    Filetime,
    Java,
    Posix,
    PosixTruncated,
    PosixNonZero,
    PosixMilli,
    PosixMicro,
    PosixNano,
    WebKit,
    DateString,
    Query,
}

struct Query {
    sql: String,
    data_type: &'static str,
    fields: Vec<(&'static str, Conversion, String)>,
    hook: Option<Hook>,
}

struct Plugin {
    name: String,
    tables: BTreeMap<String, Vec<String>>,
    queries: Vec<Query>,
}

fn plugins() -> &'static [Plugin] {
    #[derive(Deserialize)]
    struct PluginDefinition {
        name: String,
        tables: BTreeMap<String, Vec<String>>,
        queries: Vec<QueryDefinition>,
    }
    #[derive(Deserialize)]
    struct QueryDefinition {
        sql: String,
        #[serde(default)]
        data_type: String,
        fields: BTreeMap<String, String>,
        hook: Option<String>,
    }

    static PLUGINS: OnceLock<Vec<Plugin>> = OnceLock::new();
    PLUGINS.get_or_init(|| {
        let definitions: Vec<PluginDefinition> =
            serde_yaml_ng::from_str(include_str!("../../data/sqlite.yaml")).expect("valid definitions");
        let query = |query: QueryDefinition| Query {
            sql: query.sql,
            data_type: intern(&query.data_type),
            fields: query
                .fields
                .iter()
                .map(|(attribute, rule)| {
                    let (conversion, column) = rule.split_once(' ').unwrap_or(("", rule));
                    let conversion = match conversion {
                        "" if rule == "query" && attribute == "query" => Conversion::Query,
                        "" => Conversion::None,
                        "bool" => Conversion::Bool,
                        "int" => Conversion::Int,
                        "non_empty" => Conversion::NonEmpty,
                        "cocoa" => Conversion::Cocoa,
                        "filetime" => Conversion::Filetime,
                        "java" => Conversion::Java,
                        "posix" => Conversion::Posix,
                        "posix_truncated" => Conversion::PosixTruncated,
                        "posix_non_zero" => Conversion::PosixNonZero,
                        "posix_ms" => Conversion::PosixMilli,
                        "posix_us" => Conversion::PosixMicro,
                        "posix_ns" => Conversion::PosixNano,
                        "webkit" => Conversion::WebKit,
                        "date_string" => Conversion::DateString,
                        _ => panic!("unsupported conversion: {}", conversion),
                    };
                    (intern(attribute), conversion, column.to_owned())
                })
                .collect(),
            hook: query.hook.map(|name| hook(&name)),
        };
        definitions
            .into_iter()
            .map(|p| Plugin { name: p.name, tables: p.tables, queries: p.queries.into_iter().map(query).collect() })
            .collect()
    })
}

pub fn plugin_names() -> impl Iterator<Item = &'static str> {
    plugins().iter().map(|p| p.name.as_str())
}

pub struct Row<'a> {
    columns: &'a [String],
    values: Vec<Value>,
}

impl Row<'_> {
    pub fn get(&self, name: &str) -> &Value {
        self.columns.iter().rposition(|c| c == name).map_or(&Value::None, |index| &self.values[index])
    }

    pub fn text(&self, name: &str) -> &str {
        self.get(name).as_str().unwrap_or("")
    }

    pub fn integer(&self, name: &str) -> Option<i64> {
        match self.get(name) {
            Value::Float(value) => Some(*value as i64),
            value => value.as_i64(),
        }
    }

    pub fn float(&self, name: &str) -> Option<f64> {
        match self.get(name) {
            Value::Float(value) => Some(*value),
            value => value.as_i64().map(|v| v as f64),
        }
    }

    pub fn bytes(&self, name: &str) -> &[u8] {
        match self.get(name) {
            Value::Bytes(data) => data,
            value => value.as_str().unwrap_or("").as_bytes(),
        }
    }

    pub fn cocoa_time(&self, name: &str) -> Option<Dt> {
        match self.get(name) {
            Value::Int(time) => Some(Dt::int(Kind::Cocoa, *time)),
            _ => self.float(name).map(Dt::cocoa),
        }
    }

    fn convert(&self, conversion: Conversion, column: &str) -> Value {
        let time = |convert: fn(i64) -> Dt| self.integer(column).map(convert).into();
        // Zero means that the time is not set.
        let optional_time = |convert: fn(i64) -> Dt| match self.integer(column) {
            Some(0) => Dt::not_set().into(),
            value => value.map(convert).into(),
        };
        match conversion {
            Conversion::None => self.get(column).clone(),
            Conversion::Bool => self.get(column).truthy().into(),
            Conversion::Int => self.integer(column).into(),
            Conversion::NonEmpty => Some(self.get(column)).filter(|v| v.truthy()).cloned().into(),
            Conversion::Cocoa => self.cocoa_time(column).into(),
            Conversion::Filetime => optional_time(|t| Dt::filetime(t as u64)),
            Conversion::Java => optional_time(Dt::java),
            Conversion::PosixMilli => optional_time(Dt::posix_ms),
            Conversion::PosixMicro => optional_time(Dt::posix_us),
            Conversion::Posix => match self.get(column) {
                Value::Float(time) => Dt::posix_float(*time).into(),
                _ => time(Dt::posix),
            },
            Conversion::PosixTruncated => time(Dt::posix),
            Conversion::PosixNonZero => self.integer(column).filter(|t| *t != 0).map(Dt::posix).into(),
            Conversion::PosixNano => time(Dt::posix_ns),
            Conversion::WebKit => time(Dt::webkit),
            Conversion::DateString => parse_iso8601(self.text(column), "s").into(),
            Conversion::Query => Value::None,
        }
    }
}

/// Rows by the value of the first column.
type Lookup = HashMap<String, Vec<Value>>;

/// A database that is parsed by a plugin.
pub struct Database<'a> {
    pub ctx: &'a Ctx<'a>,
    pub chain: String,
    connection: &'a Connection,
    lookups: RefCell<HashMap<String, Rc<Lookup>>>,
    /// Names by user identifier, collected from other rows.
    pub usernames: RefCell<HashMap<String, Option<String>>>,
}

fn read_value(value: ValueRef) -> Value {
    match value {
        ValueRef::Null => Value::None,
        ValueRef::Integer(value) => value.into(),
        ValueRef::Real(value) => value.into(),
        ValueRef::Text(text) => String::from_utf8_lossy(text).into(),
        ValueRef::Blob(data) => Value::Bytes(data.to_vec()),
    }
}

impl Database<'_> {
    pub fn emit(&self, event: EventData) {
        self.ctx.emit(&self.chain, event);
    }

    pub fn warn(&self, message: impl std::fmt::Display) {
        self.ctx.warn(&self.chain, message);
    }

    fn query(&self, sql: &str, mut callback: impl FnMut(&Row)) -> rusqlite::Result<()> {
        let mut statement = self.connection.prepare(sql)?;
        let columns: Vec<String> = statement.column_names().into_iter().map(str::to_owned).collect();
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let values = (0..columns.len()).map(|i| row.get_ref(i).map(read_value)).collect::<rusqlite::Result<_>>()?;
            callback(&Row { columns: &columns, values });
        }
        Ok(())
    }

    /// Returns the rows of a query, that is only executed once, by the first column.
    pub fn lookup(&self, sql: &str) -> Rc<Lookup> {
        if let Some(lookup) = self.lookups.borrow().get(sql) {
            return lookup.clone();
        }
        let mut lookup = Lookup::new();
        let result = self.query(sql, |row| {
            lookup.insert(row.values[0].to_py_string(), row.values[1..].to_vec());
        });
        if let Err(e) = result {
            self.warn(format!("unable to run query with error: {}", e));
        }
        let lookup = Rc::new(lookup);
        self.lookups.borrow_mut().insert(sql.to_owned(), lookup.clone());
        lookup
    }
}

fn parse_query(database: &Database, query: &Query) {
    // The same row can be stored multiple times.
    let mut seen = HashSet::<u64, BuildHasherDefault<FxHasher>>::default();
    let hasher = BuildHasherDefault::<FxHasher>::default();
    let result = database.query(&query.sql, |row| {
        let mut text = String::new();
        for value in &row.values {
            value.write_str(&mut text);
            text.push(' ');
        }
        if !seen.insert(hasher.hash_one(&text)) {
            return;
        }
        let mut event = EventData::new(query.data_type);
        for (attribute, conversion, column) in &query.fields {
            match conversion {
                Conversion::Query => event.set(attribute, &query.sql),
                _ => event.set(attribute, row.convert(*conversion, column)),
            };
        }
        match query.hook {
            Some(hook) => {
                if let Err(Error::Failure(e)) = hook(database, row, event) {
                    database.warn(format!("unable to parse row with error: {}", e));
                }
            }
            None => database.emit(event),
        }
    });
    if let Err(e) = result {
        database.warn(format!("unable to run query with error: {}", e));
    }
}

fn read_schema(connection: &Connection) -> rusqlite::Result<HashMap<String, HashSet<String>>> {
    let mut schema: HashMap<String, HashSet<String>> = HashMap::new();
    let mut statement = connection.prepare(
        "SELECT t.name, c.name FROM sqlite_master t, pragma_table_info(t.name) c WHERE t.type = 'table'",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        schema.entry(row.get(0)?).or_default().insert(row.get(1)?);
    }
    Ok(schema)
}

fn parse_database(ctx: &Ctx, data: &[u8]) -> Result<()> {
    let connection = open_bytes(data)?;
    let schema = read_schema(&connection)?;
    for plugin in plugins() {
        let has_columns = |(table, columns): (&String, &Vec<String>)| {
            schema.get(table).is_some_and(|names| columns.iter().all(|c| names.contains(c)))
        };
        let chain = format!("sqlite/{}", plugin.name);
        if !plugin.tables.iter().all(has_columns) || !ctx.app.enabled(&chain) {
            continue;
        }
        let database = Database {
            ctx,
            chain,
            connection: &connection,
            lookups: RefCell::default(),
            usernames: RefCell::default(),
        };
        plugin.queries.iter().for_each(|query| parse_query(&database, query));
    }
    Ok(())
}

pub fn parse(ctx: &Ctx) -> Result<()> {
    parse_database(ctx, ctx.data)?;
    // Like Plaso, the database with its write-ahead log applied is a separate source of events.
    let entry = ctx.entry.sibling(&format!("{}-wal", ctx.entry.name()));
    if let Some((entry, wal)) = entry.and_then(|entry| entry.read().ok().map(|wal| (entry, wal))) {
        let data = apply_wal(ctx.data, &wal);
        let data = data.as_deref().unwrap_or(ctx.data);
        parse_database(&Ctx::new(ctx.app, &entry, data, &[]), data)?;
    }
    Ok(())
}
