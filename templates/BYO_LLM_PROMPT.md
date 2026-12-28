# BYO-LLM Contract-to-YAML Extraction Prompt ("Steve from Accounting" Friendly Guide)

No technical or coding background required! Your confidential vendor contract never gets sent to third-party monitoring servers:

1. **Step 1 — Copy the AI Instructions:** In the SLA PUNK Web Portal (`/contracts/new`), click **Copy AI Instructions to Clipboard** (or copy everything inside the gray box below). *Tip: If your contract is a huge bundle like Microsoft or AWS, type only the services listed on our monthly invoice into the optional filter box first!*
2. **Step 2 — Paste Into Your Approved AI + Attach Contract:** Open your company-approved AI chat (such as Gemini, ChatGPT, Claude, or local [Ollama](https://ollama.com/)). Paste the instructions, attach or paste your PDF/Word contract right underneath, and press **Enter**.
3. **Step 3 — Click "Copy" on the AI's Answer:** Once the AI finishes typing, click the **Copy** button on its reply. You don't need to trim anything—extra notes and bullet points are totally fine!
4. **Step 4 — Paste Into SLA PUNK & Click Save:** Back in SLA PUNK, click **Paste from Clipboard** (or press `Ctrl+V` / `Cmd+V` in the box) and click **Save Contract to Dashboard**.

```text
You are a telecom, cloud, website, and API SLA contract analyst. Read the attached service agreement or SLA schedule and extract all SLA metrics, outage definitions, credit rules, claim deadlines, mandatory claim evidence fields, exclusions, and vendor contacts.

[OPTIONAL — SERVICES WE ACTUALLY USE FROM THIS CONTRACT: e.g., Azure Multi-AZ VMs, ExpressRoute 2+ Site, Microsoft Entra ID, Exchange Online. Leave blank if single-service contract or if you want one entry per major service family.]

Output ONLY valid YAML matching the SLA PUNK schema below. Rules:
1. Do not invent or guess values. If a field is not stated in the contract (such as internal company emails, account numbers, or target IPs/URLs), set it to `null`—SLA PUNK will automatically apply safe local defaults or import it as an editable draft.
2. **Multi-Service Master / Umbrella SLAs:** If the document covers multiple distinct services/SKUs:
   - If specific services were listed above, output `monitored_services:` (a YAML list) containing one complete entry for each requested service/SKU.
   - If none were listed, output `monitored_services:` containing separate entries for the primary service families in the contract (e.g., Cloud Compute IaaS, Identity/SSO, Productivity SaaS, Private Circuit) rather than leaving `credit_tiers: []` empty.
   - For a single-service contract, output `monitored_service:` (a single mapping).
3. Set `service_category` to: `isp_circuit`, `private_circuit`, `sso_identity`, `cloud_iaas`, `saas`, `web_app`, or `api_provider`.
4. Set `sla_tier_mode` to `best_effort` if no financial SLA exists, `contractual` if credit tiers are extracted, or `umbrella_template` if an umbrella overview has no SKU selected.
5. Set `billing.period_type` to `rolling_30d_prior_to_incident` if metered PAYG fees use a rolling 30-day lookback (setting `billing_cycle_anchor_day: null`), otherwise `calendar_month`.
6. Set `credit_unit` to `service_days` (extra days), `pct_mrc` (% of monthly fee), or `pct_mrc_or_service_days` if the vendor reserves discretion to grant subscription time instead of a fee credit.
7. Set `claim_deadline_anchor` to `end_of_following_month` if claims are due at the end of the calendar month following the incident month (e.g., Feb 15 incident due March 31), or `incident_end` if measured as `claim_window_days` after the incident.
8. Populate `required_claim_fields` with any mandatory items whose omission causes automatic claim rejection.
9. Derive `recommended_interval_sec` from `availability_pct` (100% / 99.999% = 180s, 99.99% / 99.95% = 300s, 99.9% = 600s, <= 99.5% = 900s).
10. After the YAML block, list ambiguous clauses, exclusions (maintenance windows, CPE, force majeure, single-credit-per-period limits, retired SKUs), and additional vendor portals.

monitored_service:
  name: "<Service & SKU Name>"
  service_category: "isp_circuit"
  provider: "<Vendor Legal / Brand Name>"
  sla_tier_mode: "contractual"
  service_identifier: null
  account_number: null
  billing:
    period_type: "calendar_month" # calendar_month | rolling_30d_prior_to_incident
    monthly_recurring_charge: null
    currency: "USD"
    billing_cycle_anchor_day: 1
  probe_config:
    source_binding: null
    local_gateway_canary: null
    target: null
    recommended_interval_sec: 300
    breach_consecutive_failures: 3
    lightweight_probes: ["http_endpoint", "dns_check", "tls_check"]
    heavy_probes: []
    http_config:
      method: "GET"
      expected_status_codes: [200]
      capture_response_headers: ["x-request-id"]
      status_page_feed_url: null
  sla_targets:
    availability_pct: 99.99
    max_latency_ms: null
    max_packet_loss_pct: null
    max_jitter_ms: null
    max_http_error_rate_pct: null
    min_continuous_outage_minutes: null
    mttr_hours: null
  credit_rules:
    clock_starts_on: "outage_start"
    credit_issuance: "manual_claim"
    credit_unit: "pct_mrc" # pct_mrc | service_days | pct_mrc_or_service_days
    claim_deadline_anchor: "incident_end" # incident_end | end_of_following_month
    ticket_open_deadline_hours: null
    initial_notice_business_days: null
    claim_window_days: 30
    monthly_credit_cap_pct: 100
    required_claim_fields: []
    credit_tiers:
      - uptime_below_pct: 99.99
        credit_value: 10
  internal_contacts:
    helpdesk_email: null
    neteng_email: null
    business_office_email: null
  external_contacts:
    noc_email: null
    noc_phone: null
    support_portal_url: null
    additional_support_portals: {}
    reseller_csp_email: null
    billing_dispute_email: null
    account_rep_email: null
```
