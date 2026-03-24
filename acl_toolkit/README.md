# ACL Toolkit

Windows/NAS ACL Audit and Remediation Tool

## Objective

ACL Toolkit is a Python-based tool designed to audit and remediate Access Control Lists (ACLs) on Windows directories and NAS shares. It provides a guided console interface for:

- Auditing ACLs across a directory tree
- Generating detailed CSV reports
- Creating remediation target definitions
- Comparing current state vs. target state
- Generating PowerShell scripts for simulation or application
- Backing up ACL state before changes

## Architecture

### Technology Stack

- **Python**: Orchestration, wizard UI, CSV/JSON parsing, script generation
- **PowerShell**: Actual ACL reading and modification via Windows APIs
- **Rich**: Console UI with tables, panels, and progress indicators

### Project Structure

```
acl_toolkit/
├── main.py                 # Entry point
├── requirements.txt       # Python dependencies
├── config/
│   ├── settings.json      # Application settings
│   └── accounts.json      # Identity classification rules
├── core/
│   ├── models.py          # Data models (AceEntry, RemediationTarget, etc.)
│   ├── audit.py           # Audit processing and report generation
│   ├── planner.py         # Remediation plan generation
│   ├── policy.py          # Policy engine and rollback handling
│   ├── powershell.py      # PowerShell script generation
│   ├── classification.py  # Identity classification heuristics
│   └── run_manager.py     # Run lifecycle management
├── ui/
│   ├── wizard.py          # Main wizard orchestration
│   ├── renderers.py       # Rich table and panel renderers
│   └── prompts.py         # User interaction prompts
├── ps/
│   ├── audit_acl.ps1      # PowerShell audit script
│   └── apply_acl_template.ps1  # PowerShell apply template
├── examples/              # Example CSV files
├── runs/                  # Output directory for runs
└── tests/                 # Unit tests
```

## Key Concepts

### Directory-Only Scope

This tool **only manages directories**. Files are:
- Never analyzed individually
- Never modified individually
- Always inherited from parent directory permissions

When a permission is set on a directory, it applies to the entire subtree.

### Permission Types

Three simplified business permission types are used:

| Type | PowerShell Rights | Description |
|------|------------------|-------------|
| `FULL` | FullControl | Complete access |
| `READ` | ReadAndExecute | Read and execute |
| `WRITE` | Modify | Read, write, execute, delete |

### Remediation Model

The remediation target is the **absolute truth**:
- Existing ACLs are only used for audit and reporting
- The remediation target defines what should be in place
- Inheritance logic from existing ACLs is ignored
- The tool rebuilds ACLs based solely on targets

## Installation

### Requirements

- Windows OS (for PowerShell integration)
- Python 3.8+
- PowerShell 5.1+

### Setup

```bash
# Install dependencies
pip install -r requirements.txt
```

### Configuration

Edit `config/accounts.json` to define:
- Ignored accounts (builtin/admin accounts to skip)
- Service accounts (explicit service account names)
- Service patterns (regex patterns for service accounts)
- Group patterns (regex patterns for group names)
- Builtin accounts (Windows builtin accounts)

## Usage

### Running the Wizard

```bash
python main.py
```

### Wizard Menu

1. **New Run**: Start a new audit run
2. **Select Existing Run**: Load a previous run
3. **Launch Audit**: Execute PowerShell audit script
4. **Display Audit Summary**: View audit results
5. **Generate Initial Remediation Target**: Create target CSV from audit
6. **Load Remediation Target**: Load existing target file
7. **Generate Remediation Plan**: Compare audit to target
8. **Generate Simulation Script**: Create simulation PowerShell script
9. **Generate Apply Script**: Create apply PowerShell script
10. **Execute PowerShell Script**: Run a generated script
11. **Settings**: View current configuration
12. **Quit**: Exit

## CSV File Formats

### audit_acl.csv

Output from audit. One row per ACE.

| Column | Description |
|--------|-------------|
| Path | Directory path |
| Identity | User or group name |
| AccessType | Allow/Deny |
| RightsRaw | Raw PowerShell rights string |
| PermissionNormalized | FULL/READ/WRITE |
| ObjectType | Always "Directory" |
| SourceRunId | Run identifier |

### identities.csv

Summary of identities found across all directories.

| Column | Description |
|--------|-------------|
| Identity | User or group name |
| Occurrences | Total ACE count |
| PathsCount | Number of unique paths |
| PermissionsSeen | Pipe-separated permissions |
| SuggestedType | BUILTIN/SERVICE/GROUP/HUMANPROBABLE/UNKNOWN |
| Confidence | Classification confidence (0-1) |
| Comment | Additional notes |

### folders_summary.csv

Summary of ACL state per directory.

| Column | Description |
|--------|-------------|
| Path | Directory path |
| AceCount | Number of ACEs |
| IdentitiesCount | Number of unique identities |
| PermissionsSeen | Pipe-separated permissions |
| HasNonStandardPermissions | TRUE if non-standard perms found |
| Comment | Additional notes |

### remediation_target.csv

**Input file** defining the desired ACL state.

| Column | Description |
|--------|-------------|
| Path | Directory path |
| Identity | User or group name |
| Permission | FULL/READ/WRITE |
| Apply | TRUE/FALSE - whether to apply this rule |
| Comment | Business justification |

### remediation_plan.csv

Output showing comparison between audit and target.

| Column | Description |
|--------|-------------|
| Action | ADD/REMOVE/KEEP |
| Path | Directory path |
| Identity | User or group name |
| Permission | FULL/READ/WRITE |
| Approved | TRUE/FALSE |
| Comment | Explanation |

### backup_sddl.csv

SDDL backups for rollback capability.

| Column | Description |
|--------|-------------|
| Path | Directory path |
| Sddl | Security Descriptor Definition Language string |
| RunId | Run identifier |

## Workflow

### Typical Remediation Flow

1. **Start New Run** → Select root directory
2. **Launch Audit** → PowerShell scans directories
3. **Review Summary** → Check identities and folders
4. **Generate Initial Target** → Create template from current state
5. **Edit Target CSV** → Set Apply=TRUE for desired rules, adjust permissions
6. **Generate Plan** → Compare current vs. target
7. **Review Plan** → Check ADD/REMOVE/KEEP actions
8. **Generate Simulation** → Test what would happen
9. **Execute Simulation** → Preview changes (no actual changes)
10. **Generate Apply Script** → Create production script
11. **Execute Apply** → Actually apply changes

### Simulation vs. Apply

- **Simulation**: Shows what would change without making changes
- **Apply**: Actually modifies ACLs (after SDDL backup)

## Mode of Operation

### Remediation Philosophy

The remediation engine works as follows:

1. For each directory in `remediation_target.csv` with `Apply=TRUE`:
   - Load target permissions
   - Save current SDDL to `backup_sddl.csv`
   - Rebuild ACL from scratch (remove existing rules for those identities)
   - Apply only the target permissions
   - Use standard Windows inheritance flags

2. Inheritance is handled by Windows:
   - `ContainerInherit` + `ObjectInherit` for child objects
   - Propagation flags set to `None` (inherit to all children)

### What Is NOT Done

- Existing inheritance chains are not analyzed
- Historical permissions are not preserved
- File-specific permissions are never touched
- AD queries are never made
- Identity resolution beyond string matching

## Rollback

If remediation causes issues:

1. Find the `backup_sddl.csv` from the run
2. Use PowerShell to restore:
```powershell
$backup = Import-Csv backup_sddl.csv
foreach ($row in $backup) {
    $acl = Get-Acl $row.Path
    $acl.Sddl = $row.Sddl
    Set-Acl -Path $row.Path -AclObject $acl
}
```

## Known Limitations

1. **No AD Integration**: Identities are treated as strings; no lookup or validation against Active Directory

2. **Directory-Only**: Files are never audited or modified; they inherit from parent directories

3. **Target Is Truth**: The remediation target completely replaces existing permissions for listed identities; no merge logic

4. **PowerShell Required**: The tool cannot function without PowerShell on Windows

5. **No Remote Execution**: Audit and apply scripts must run on the target machine or with appropriate remoting configured

6. **Backup Is Per-Run**: Each apply run creates its own backup; earlier backups may be overwritten

## Testing

```bash
# Run all tests
pytest tests/ -v

# Run with coverage
pytest tests/ -v --cov=core --cov=ui

# Run specific test file
pytest tests/test_planner.py -v
```

## CSV Examples

See `examples/` directory for sample files:
- `audit_acl.csv` - Example audit output
- `remediation_target.csv` - Example remediation definition
- `remediation_plan.csv` - Example comparison output

## License

Internal use only.
