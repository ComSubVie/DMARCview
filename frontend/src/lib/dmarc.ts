export type DmarcWarningRecord = {
  spf: string;
  dkim: string;
  spf_entries: { domain: string; result: string }[];
  dkim_entries: { domain: string; selector: string; result: string }[];
  header_from: string | null;
  envelope_from: string | null;
  disposition: string | null;
  reason: { type: string | null; comment: string | null } | null;
};

function domainOf(value: string | null): string {
  if (!value) return "";
  const text = value.trim().toLowerCase().replace(/\.$/, "");
  return text.includes("@") ? text.slice(text.lastIndexOf("@") + 1) : text;
}

/**
 * Surface contradictions in a reporter's own aggregate record without
 * overriding it. DMARC alignment is always taken from policy_evaluated.
 */
export function reporterWarnings(record: DmarcWarningRecord, policyP?: string | null): string[] {
  const warnings: string[] = [];
  const rawSpfPass = record.spf_entries.some((entry) => entry.result.toLowerCase() === "pass");
  const header = domainOf(record.header_from);
  const envelope = domainOf(record.envelope_from);
  if (record.spf !== "pass" && rawSpfPass && header && envelope && header === envelope) {
    warnings.push(
      `Reporter inconsistency: SPF authentication passed for ${header}, and header_from/envelope_from are aligned, but DMARC SPF alignment is marked ${record.spf}.`,
    );
  }
  if (record.dkim === "fail" && record.dkim_entries.length === 0) {
    warnings.push(
      "Reporter detail gap: DKIM alignment is fail, but no per-signature DKIM results were included.",
    );
  }
  if (
    (record.disposition ?? "none").toLowerCase() === "none" &&
    (policyP ?? "").toLowerCase() === "reject" &&
    !record.reason?.type
  ) {
    warnings.push(
      "Reporter inconsistency: disposition is none under p=reject, but no policy override reason was supplied.",
    );
  }
  return warnings;
}
