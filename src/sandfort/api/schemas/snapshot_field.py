"""Published description of the ``snapshot`` field of a sandbox create request.

Kept out of ``sandboxes.py`` (already over the file-size ceiling). The text describes what
``sandfort.services.sandbox_snapshot_resolution`` and ``sandfort.images.dockerfile`` do. A value
with the ``snap_`` prefix is looked up as an id and is a 404 when no visible snapshot has it. Any
other value is looked up as a name, and a name that matches no visible snapshot stays an image
reference, so a label-scoped key cannot tell a deleted snapshot from one outside its scope.
"""

SNAPSHOT_FIELD_DESCRIPTION = (
    "Snapshot id, snapshot name, or image reference. A snapshot name of the organization wins "
    "over an image of the same name. "
    "A value without the `snap_` prefix that matches no snapshot name visible to the key, "
    "including the name of a deleted snapshot or a mistyped name, is not refused at create: "
    "it is pulled as an image reference, and the create job fails as `image_not_found` when "
    "no such image exists. "
    "If a registry does serve an image under that name, that image runs. "
    "A `snap_` id that matches no visible snapshot is refused at create with 404. "
    "An image ID or a reserved repository reference is refused at create with 422. "
    "`SANDFORT_ALLOWED_REGISTRIES` limits the registries an image reference may name (422 at "
    "create otherwise). When it is empty or `*`, any registry is allowed except one named by an "
    "IP address or a loopback name, which the operator must list by name. A snapshot whose "
    "stored image names a registry that is not allowed is refused at create with 422."
)

SNAPSHOT_ONLY_DESCRIPTION = (
    "When true, `snapshot` must name a snapshot: a value without the `snap_` prefix that "
    "matches no snapshot name visible to the key (a deleted snapshot, a mistyped name, or one "
    "outside a label scoped key) is refused at create with 404 instead of being pulled as an "
    "image reference, and no job, sandbox or quota reservation is made. A `snap_` id and a "
    "visible snapshot name behave as without the flag. When false (the default) the image "
    "reference fallback described on `snapshot` applies. Has no effect when no snapshot is "
    "given."
)
