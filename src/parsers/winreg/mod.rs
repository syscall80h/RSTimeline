//! Windows NT Registry (REGF) files.

mod amcache;
mod appcompatcache;
mod mru;
mod plugins;

use crate::engine::{App, Ctx, Error, Result};
use crate::regf::{Hive, Key, Object, REG_MULTI_SZ};
use crate::regf_log::{recover_file, Recovery};
use crate::value::{EventData, Value};
use rustc_hash::FxHashMap;

type R = std::result::Result<(), String>;

pub struct Plugin {
    name: &'static str,
    /// Paths of the supported keys; see `Dispatch::find` for the exceptions.
    paths: &'static [&'static str],
    parse: fn(&Reg, &Key) -> R,
}

const DEFAULT: Plugin = Plugin { name: "winreg_default", paths: &[], parse: |reg, key| reg.default_event(key, &[]) };

fn all_plugins() -> Vec<Plugin> {
    let mut plugins = vec![amcache::PLUGIN, appcompatcache::PLUGIN];
    plugins.extend(mru::PLUGINS);
    plugins.extend(plugins::PLUGINS);
    plugins.push(DEFAULT);
    plugins
}

pub fn plugin_names() -> Vec<&'static str> {
    all_plugins().iter().map(|p| p.name).collect()
}

/// Finds the plugin of a key.
pub struct Dispatch {
    plugins: Vec<Plugin>,
    by_path: FxHashMap<String, usize>,
}

impl Dispatch {
    fn new(app: &App) -> Self {
        let enabled = |p: &Plugin| app.enabled(&format!("winreg/{}", p.name));
        let plugins: Vec<Plugin> = all_plugins().into_iter().filter(enabled).collect();
        let mut by_path = FxHashMap::default();
        for (index, plugin) in plugins.iter().enumerate() {
            for path in plugin.paths {
                let path = path.to_lowercase();
                // Keys of 32-bit applications are redirected on 64-bit systems.
                let redirected = [
                    "hkey_current_user\\software\\classes",
                    "hkey_current_user\\software",
                    "hkey_local_machine\\software\\classes",
                    "hkey_local_machine\\software",
                ]
                .iter()
                .find_map(|prefix| path.strip_prefix(prefix).map(|rest| format!("{}\\wow6432node{}", prefix, rest)));
                by_path.entry(path).or_insert(index);
                if let Some(path) = redirected {
                    by_path.entry(path).or_insert(index);
                }
            }
        }
        Dispatch { plugins, by_path }
    }

    fn named(&self, name: &str) -> Option<&Plugin> {
        self.plugins.iter().find(|p| p.name == name)
    }

    fn find(&self, key: &Key) -> Option<&Plugin> {
        const CONTROL_SET: &str = "hkey_local_machine\\system\\controlset";
        let mut path = key.path.to_lowercase();
        if path.len() >= 39 && path.starts_with(CONTROL_SET) && path.is_char_boundary(39) {
            path = format!("hkey_local_machine\\system\\currentcontrolset{}", &path[39..]);
        }
        if let Some(index) = self.by_path.get(&path) {
            return Some(&self.plugins[*index]);
        }
        // The remaining plugins depend on the names of the values.
        let values = key.value_names();
        let has = |name: &str| values.iter().any(|v| v == name);
        if has("a") && has("MRUList") && !path.ends_with("\\explorer\\desktopstreammru") {
            if let Some(plugin) = self.named("mrulist_string") {
                return Some(plugin);
            }
        }
        if has("0") && has("MRUListEx") && !mru::is_shell_item_key(&path) {
            if let Some(plugin) = self.named("mrulistex_string") {
                return Some(plugin);
            }
        }
        if has("Start") && has("Type") {
            if let Some(plugin) = self.named("windows_services") {
                return Some(plugin);
            }
        }
        self.named("winreg_default")
    }
}

/// Registry file that is being parsed.
pub struct Reg<'a> {
    ctx: &'a Ctx<'a>,
}

fn event(data_type: &'static str, key: &Key) -> EventData {
    EventData::new(data_type).with("key_path", key.path.as_str()).with("last_written_time", key.written())
}

impl Reg<'_> {
    fn emit(&self, plugin: &str, event: EventData) {
        self.ctx.emit(&format!("winreg/{}", plugin), event);
    }

    fn warn(&self, plugin: &str, key: &Key, message: impl std::fmt::Display) {
        self.ctx.warn(&format!("winreg/{}", plugin), format!("in key: {} {}", key.path, message));
    }

    /// Produces an event with all values of the key.
    fn default_event(&self, key: &Key, skip: &[&str]) -> R {
        self.default_event_of("winreg_default", key, skip)
    }

    fn default_event_of(&self, plugin: &str, key: &Key, skip: &[&str]) -> R {
        let event = event("windows:registry:key_value", key).with("values", self.values(key, skip)?);
        self.emit(plugin, event);
        Ok(())
    }

    /// Returns the name, data type and data string of the values of a key.
    fn values(&self, key: &Key, skip: &[&str]) -> std::result::Result<Option<Vec<Value>>, String> {
        let mut out = Vec::new();
        for value in key.values() {
            if skip.iter().any(|s| value.name.eq_ignore_ascii_case(s)) {
                continue;
            }
            let data = value.data()?;
            let size = || Value::Str(format!("({} bytes)", data.len()));
            let text = if data.is_empty() {
                Value::None
            } else if value.is_string() || value.is_integer() || value.kind == REG_MULTI_SZ {
                match value.object() {
                    Ok(Object::Strings(list)) => format!("[{}]", list.join(", ")).into(),
                    Ok(Object::Integer(v)) => v.to_string().into(),
                    Ok(Object::Text(s)) => s.into(),
                    Ok(_) => Value::None,
                    Err(e) => {
                        self.warn("winreg_default", key, e);
                        size()
                    }
                }
            } else {
                size()
            };
            out.push(Value::List(vec![value.name.clone().into(), Value::Static(value.type_name()), text]));
        }
        Ok((!out.is_empty()).then_some(out))
    }
}

/// Data of a value, or nothing when the value does not exist.
fn object(key: &Key, name: &str) -> std::result::Result<Object, String> {
    key.value(name).map_or(Ok(Object::None), |v| v.object())
}

/// Determines where in the registry a file is mounted.
pub fn mount_point(root: &Key) -> std::result::Result<&'static str, String> {
    const MAPPINGS: &[(&str, &[&str])] = &[
        ("HKEY_LOCAL_MACHINE", &["Config", "Enum", "Hardware", "Network", "Software", "System"]),
        (
            "HKEY_USERS",
            &[
                ".DEFAULT\\AppEvents",
                ".DEFAULT\\Control Panel",
                ".DEFAULT\\Keyboard Layout",
                ".DEFAULT\\Network",
                ".DEFAULT\\Software",
            ],
        ),
        (
            "HKEY_CURRENT_USER",
            &["AppEvents", "Console", "Control Panel", "Environment", "Keyboard Layout", "Software"],
        ),
        ("HKEY_CURRENT_USER\\Software\\Classes", &["Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion"]),
        ("HKEY_CURRENT_USER\\Software\\Classes", &["Software\\Microsoft\\Windows\\CurrentVersion"]),
        ("HKEY_LOCAL_MACHINE\\SAM", &["SAM\\Domains\\Account\\Users"]),
        ("HKEY_LOCAL_MACHINE\\Security", &["Policy\\PolAdtEv"]),
        ("HKEY_LOCAL_MACHINE\\Software", &["Microsoft\\Windows\\CurrentVersion\\App Paths"]),
        ("HKEY_LOCAL_MACHINE\\System", &["MountedDevices", "Select", "Setup"]),
    ];
    let mut matches: Vec<&str> =
        MAPPINGS.iter().filter(|m| m.1.iter().all(|p| root.find(p).is_some())).map(|m| m.0).collect();
    if matches.len() > 1 && matches.iter().all(|m| m.starts_with("HKEY_CURRENT_USER")) {
        // The current user mapping is the least specific one.
        matches.sort();
        matches.dedup();
        if matches.len() == 2 {
            matches.pop();
        }
    }
    match matches[..] {
        [] => Ok(""),
        [one] => Ok(one),
        _ => Err("unable to resolve Windows Registry file mapping".into()),
    }
}

pub fn parse(ctx: &Ctx) -> Result<()> {
    let recovered = match recover_file(ctx.entry, ctx.data) {
        Recovery::Clean => None,
        Recovery::Recovered(data) => Some(data),
        Recovery::Dirty => {
            ctx.warn("winreg", "file has changes that were not written and no usable transaction logs");
            None
        }
    };
    let hive = Hive::open(recovered.as_deref().unwrap_or(ctx.data)).map_err(Error::Failure)?;
    let root = hive.root("").map_err(Error::Failure)?;
    let prefix = mount_point(&root).map_err(Error::Failure)?;
    let root = hive.root(prefix).map_err(Error::Failure)?;
    let reg = Reg { ctx };
    let dispatch = ctx.app.registry.get_or_init(|| Dispatch::new(ctx.app));
    walk(&reg, dispatch, &root, 0);
    Ok(())
}

fn walk(reg: &Reg, dispatch: &Dispatch, key: &Key, depth: usize) {
    if let Some(plugin) = dispatch.find(key) {
        if let Err(e) = (plugin.parse)(reg, key) {
            reg.warn(plugin.name, key, format!("error: {}", e));
        }
    }
    let (keys, errors) = key.try_sub_keys();
    for error in errors {
        reg.warn("", key, format!("error: {}", error));
    }
    if depth >= 512 {
        return;
    }
    if keys.len() >= 32 {
        use rayon::prelude::*;
        keys.par_iter().for_each(|k| walk(reg, dispatch, k, depth + 1));
    } else {
        keys.iter().for_each(|k| walk(reg, dispatch, k, depth + 1));
    }
}
