//! Package name, label, version and SDK levels from the manifest.

use apkscope::{
    Manifest,
    axml::Attribute,
    manifest::{Read, SdkLevel, Text, Typed, attr, lite_text},
};

use crate::apk::Resources;

/// Each field is `None` if the manifest does not state it or is damaged there.
pub struct Pkg {
    pub name: Option<String>,
    pub label: Option<String>,
    pub version_name: Option<String>,
    pub version_code: Option<i32>,
    pub min_sdk: Option<String>,
    pub target_sdk: Option<String>,
}

pub fn read<'a>(manifest: &Manifest<'_, 'a>, resources: &Resources<'a>) -> Pkg {
    let value = |attribute: Option<Attribute<'a>>| {
        Typed::retrieve(attribute.as_ref(), resources).unwrap_or(Typed::NULL)
    };
    let label = match manifest.application() {
        Ok(Some(app)) => value(app.attribute(attr::LABEL)),
        _ => Typed::NULL,
    };
    let sdk = manifest.sdk(resources).ok();
    Pkg {
        name: manifest.package().and_then(|a| text(&lite_text(&a))),
        label: text(&label.get_string()),
        version_name: text(&value(manifest.version_name()).get_string()),
        version_code: match value(manifest.version_code()).get_int() {
            Read::Value(code) => Some(code),
            _ => None,
        },
        min_sdk: sdk.as_ref().and_then(|sdk| level(&sdk.min)),
        target_sdk: sdk.as_ref().and_then(|sdk| level(&sdk.target)),
    }
}

fn level(level: &SdkLevel<'_>) -> Option<String> {
    match level {
        SdkLevel::Api(api) => Some(api.to_string()),
        SdkLevel::Codename(name) => text(name),
    }
}

fn text(text: &Text<'_>) -> Option<String> {
    let mut out = String::new();
    text.write(&mut out)
        .expect("writing to a String cannot fail");
    (!text.is_null()).then_some(out)
}
