//! File system metadata.

use crate::engine::{location, display_name, Ctx};
use crate::value::EventData;

pub fn parse(ctx: &Ctx) {
    let entry = ctx.entry;
    let mut event = EventData::new("fs:stat");
    event
        .set("access_time", entry.times.access.clone())
        .set("added_time", entry.times.added.clone())
        .set("attribute_names", (!entry.attribute_names.is_empty()).then(|| entry.attribute_names.clone()))
        .set("backup_time", entry.times.backup.clone())
        .set("change_time", entry.times.change.clone())
        .set("creation_time", entry.times.creation.clone())
        .set("deletion_time", entry.times.deletion.clone())
        .set("display_name", display_name(entry))
        .set("file_entry_type", entry.kind.name())
        .set("file_size", entry.size)
        .set("file_system_type", entry.fs.type_name())
        .set("filename", location(entry))
        .set("group_identifier", entry.group)
        .set("inode", entry.inode.map(|inode| inode.to_string()))
        .set("is_allocated", true)
        .set("mode", entry.mode)
        .set("modification_time", entry.times.modification.clone())
        .set("number_of_links", entry.links)
        .set("owner_identifier", entry.owner);
    ctx.emit("filestat", event);
}
