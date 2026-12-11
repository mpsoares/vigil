# Acme Shop (Synthetic Demo Fixture)

This directory is a **synthetic, intentionally vulnerable** mixed .NET + npm repository used exclusively to demonstrate and test `vigil`.

It contains no executable code or secrets—only minimal `.csproj`, `obj/project.assets.json`, `package.json`, and `package-lock.json` (v3) dependency inventories referencing well-known historical vulnerable package versions.

## Try it with `vigil`

```powershell
# Launch interactive TUI
.\vigil.exe .\examples\acme-shop

# Run enriched executive summary
.\vigil.exe scan .\examples\acme-shop --enrich all --view summary --sort epss --no-tui

# Generate per-service Azure DevOps / HTML developer tickets
.\vigil.exe scan .\examples\acme-shop --min-severity high --enrich all --format html --split-by service --output-dir .\demo-tickets
```
