//! Presets of parsers per operating system.

use std::sync::OnceLock;

use serde::Deserialize;

#[derive(Deserialize)]
struct OperatingSystem {
    family: Option<String>,
    product: Option<String>,
}

#[derive(Deserialize)]
pub struct Preset {
    pub name: String,
    #[serde(default)]
    operating_systems: Vec<OperatingSystem>,
    pub parsers: Vec<String>,
}

pub fn presets() -> &'static [Preset] {
    static PRESETS: OnceLock<Vec<Preset>> = OnceLock::new();
    PRESETS.get_or_init(|| {
        serde_yaml_ng::Deserializer::from_str(include_str!("../data/presets.yaml"))
            .map(|document| Preset::deserialize(document).expect("invalid preset"))
            .collect()
    })
}

/// Replaces the name of a preset by those of its parsers.
pub fn expand(name: &str, names: &mut Vec<String>) {
    match presets().iter().find(|preset| preset.name == name) {
        Some(preset) => preset.parsers.iter().for_each(|parser| expand(parser, names)),
        None => names.push(name.to_owned()),
    }
}

/// Returns the names of the presets that Plaso uses by default for an operating system.
pub fn find_presets(family: &str, product: Option<&str>) -> Vec<&'static str> {
    const PRODUCTS: [&str; 15] = [
        "2000", "2003", "2003 R2", "2008", "2008 R2", "2012", "2012 R2", "2016", "2019", "7", "8", "8.1", "10", "Vista",
        "XP",
    ];
    let product = product.and_then(short_product_name);
    // Plaso does not know the family of other versions and uses all parsers for these.
    let is_known = product.as_ref().is_none_or(|product| PRODUCTS.contains(&product.as_str()));
    let is_match = |system: &OperatingSystem| match (&system.product, &product) {
        (Some(name), Some(product)) => name.strip_prefix("Windows ") == Some(product),
        (Some(_), None) => false,
        (None, _) => system.family.as_deref() == Some(family) && is_known,
    };
    let presets = presets().iter().filter(|preset| preset.operating_systems.iter().any(is_match));
    presets.map(|preset| preset.name.as_str()).collect()
}

/// Returns the version in a name such as "Windows Server 2008 R2 Standard".
fn short_product_name(product: &str) -> Option<String> {
    let mut words = product.split(' ').skip_while(|word| !word.eq_ignore_ascii_case("windows")).skip(1).peekable();
    words.next_if(|word| ["(r)", "server", "web"].contains(&word.to_lowercase().as_str()));
    let version = words.next()?;
    let has_release = words.next().is_some_and(|word| word.eq_ignore_ascii_case("r2"));
    Some(if has_release { format!("{} R2", version) } else { version.to_owned() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_presets_of_operating_systems() {
        assert_eq!(find_presets("Windows NT", None), ["win7"]);
        assert_eq!(find_presets("Windows NT", Some("Windows 7 Ultimate")), ["win7"]);
        assert_eq!(find_presets("Windows NT", Some("Microsoft Windows XP")), ["win7", "winxp"]);
        assert_eq!(find_presets("Windows NT", Some("Windows Server 2022 Standard")), Vec::<&str>::new());
        assert_eq!(find_presets("Linux", None), ["linux"]);
    }

    #[test]
    fn expands_nested_presets() {
        let mut names = Vec::new();
        expand("win7_slow", &mut names);
        assert!(["mft", "winevtx", "winreg", "chrome_cache"].iter().all(|name| names.iter().any(|n| n == name)));
        assert!(!names.iter().any(|name| name.starts_with("win7")));
    }
}
