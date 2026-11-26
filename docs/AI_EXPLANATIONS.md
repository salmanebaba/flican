# Explain source scan findings

`flican explain` asks your LiteLLM gateway to summarize Gitleaks, Semgrep, Trivy,
and Checkov findings and prioritize defensive next steps. It reads the normalized
findings of a completed standalone source scan, including one blocked by
policy. Run it with the same local Flican state used for the scan so it can
verify the report.

## Configure the LiteLLM gateway

Use your team's gateway or run your own. Define a chat model alias in the
gateway's configuration and supply your provider keys in the gateway's
environment or secret store. For example, a gateway operator can route
`flican-triage` to Gemini with the following entry. Replace the placeholder
with a chat-capable model enabled for your account.

```yaml
model_list:
  - model_name: flican-triage
    litellm_params:
      model: "gemini/<model-id>"
      api_key: os.environ/GEMINI_API_KEY
```

Ollama, vLLM, and OpenAI are also upstream options. For strictly local
inference, configure the alias and its fallbacks to use only local models.
Review the gateway's prompt and response logging, since the gateway receives
the finding metadata. [LiteLLM providers](https://docs.litellm.ai/docs/providers)
· [LiteLLM logging](https://docs.litellm.ai/docs/proxy/logging)

For a Docker-based local setup, put LiteLLM and vLLM on a shared Docker
network. If the vLLM container is named `vllm`, configure the following model
on the gateway. Use the model ID returned by vLLM's `/v1/models` endpoint.

```yaml
model_list:
  - model_name: flican-local
    litellm_params:
      model: hosted_vllm/Qwen/Qwen3-0.6B
      api_base: http://vllm:8000/v1
```

Use LiteLLM's connection test to check the alias from the gateway. The host
CLI connects to LiteLLM on port 4000. The gateway uses the vLLM container
name and port 8000 on the shared network.
[LiteLLM vLLM setup](https://docs.litellm.ai/docs/providers/vllm)

For spending control, create a LiteLLM virtual key scoped to your alias.
Set its budget, reset period, and rate limits in LiteLLM. Budget enforcement
requires a database-backed gateway. Verify that the gateway prices your routed
models and rejects requests when the key reaches its budget.
[LiteLLM budgets and rate limits](https://docs.litellm.ai/docs/proxy/users)

## Configure Flican

Add an `ai` section to the scanned project's `flican.yaml`. The profile's
`model` must match an alias offered by the gateway. Flican reads this
configuration from the project recorded in the run, so you can use the new
profile with an existing run.

```yaml
ai:
  profiles:
    gateway:
      base_url: http://127.0.0.1:4000/v1
      model: flican-triage
      api_key_env: LITELLM_API_KEY
    local:
      base_url: http://127.0.0.1:4000/v1
      model: flican-local
      api_key_env: LITELLM_API_KEY
      structured_output: true
```

In `api_key_env`, use `LITELLM_API_KEY` or a name beginning with
`LITELLM_API_KEY_` to reference a key supplied through your environment or CI
secret manager. Omit `api_key_env` for an unauthenticated gateway. Without
`base_url`, Flican connects to `http://127.0.0.1:4000/v1`.
Give the virtual key access to the alias selected by the profile.

Remote gateways use HTTPS and require `allow_remote: true` in the profile.
When authenticating to a custom gateway URL, set `FLICAN_LITELLM_TRUSTED_URL`
in your environment to the intended `base_url`. Flican checks it before
sending the key. The default loopback gateway works with just the key.
Flican appends `/chat/completions` to the base URL and disables redirects.

Set `structured_output: true` on a profile whose gateway model supports
JSON Schema responses, such as a compatible vLLM route. Flican then sends
the summary schema with the request. This can help models that put reasoning
text around the JSON. The option defaults to `false`.

## Choose scanners

By default, Flican summarizes findings from every scanner. Use
`--finding N` to select the one-based scanner position in the `scanners` array
in `reports/findings.json`. For example, if the report lists
`[gitleaks, semgrep, trivy]`, `--finding 3` summarizes all Trivy findings.

```bash
flican explain .flican/runs/RUN_ID --profile gateway
flican explain .flican/runs/RUN_ID --finding 3 --profile gateway
```

Flican sends all selected findings in one request, in report order. A
selection with zero findings makes zero requests. The model can reference the
original finding numbers in its summary.

For Trivy, Flican prints a remediation list from the scan report before
contacting the model. It groups advisories by package and installed version,
orders the groups by their highest severity, and preserves the fix versions
reported for each advisory. Those values can name fixes for different release
branches. Choose a compatible release that covers the affected advisories and
rescan. The report-based list stays the same for a given selection and is
printed even if the gateway fails.

The AI summary may vary between requests and can misstate a package's
severity or its relationship to another dependency. Use the scan report
and the report-based remediation list when deciding which issues to fix.
JSON Schema constrains the shape of the response. The project's severity
policy uses scanner results.

Each finding entry includes its report position, scanner name, rule or advisory
ID, and severity.
Trivy findings also include the package and installed version, plus the
scanner-reported fixed version when available. Checkov findings include the
framework and severity source when available. Source files, paths, secret
values, report descriptions, raw reports, and logs stay local. Package names
can disclose internal dependency names, so choose a profile permitted to
receive them.

Flican requests at most 1,024 output tokens for the summary and up to five AI
suggestions for findings from scanners other than Trivy. The request must fit
the configured model's input limit. For a large report, you can narrow the
selection to one scanner. Review the suggestions against the scan report
before applying them. The scan's policy decision comes from Flican. A
connection, configuration, verification, or response error makes
`explain` exit with code `2`.
