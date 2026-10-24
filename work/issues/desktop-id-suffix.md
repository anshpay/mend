# Desktop IDs with .desktop suffix accepted by overrides

Fixed: `mend patch override mend-fixture.desktop` and `mend patch override mend-fixture` resolve the same desktop entry and use the same package namespace for patch IDs.

The original exact lookup appended `.desktop` unconditionally, searching for `mend-fixture.desktop.desktop`. Exact lookup now strips one suffix before constructing the filename. Package-name `Exec=` fallback and missing-entry diagnostics retain their existing behavior.

Regression coverage creates an isolated user desktop entry, creates overrides using both input forms, checks their desktop ID, output path, package namespace, and resulting flags, and verifies package-name fallback and the missing-entry error. The test fails with the original exact lookup and passes with the fix.
