# Input schema

One JSON object. Required sections: `model`, `intended_use`, `data`,
`evals`, `controls`, `threats`. `limitations` is optional but warned about
when missing. See `examples/sample_model.json` for a complete fictional
example.

| Field | Rules |
|---|---|
| `model.name/version/owner/provider/type` | non-empty strings |
| `intended_use.summary` | non-empty string |
| `intended_use.allowed` / `out_of_scope` | non-empty lists of strings |
| `data.sources` | non-empty list of strings |
| `data.personal_data` | boolean (required) |
| `data.retention` | non-empty string |
| `data.no_training` | `true`, `false`, or `null`/absent = **unknown** (warns; blocks the gate when personal data is involved) |
| `evals[].status` | `pass` / `fail` / `unknown` (`fail` blocks the gate) |
| `controls[].effectiveness` | number in [0, 1] — a judgement input, not a measurement |
| `controls[].type` | `preventive` / `detective` / `corrective` |
| `threats[].likelihood`, `impact` | integers 1–5 |
| `threats[].category` | `prompt_injection`, `data_leakage`, `tool_misuse`, `model_extraction`, `supply_chain`, `bias_and_harm`, `availability`, `privacy`, `other` |
| `threats[].controls` | list of existing control ids; may be empty (warns) |

Ids must be unique within threats and within controls; every control
reference must resolve. Validation errors name the exact JSON path.
