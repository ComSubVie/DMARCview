export function certificateKeyLabel(details: Record<string, unknown> | undefined): string {
  const raw = String(details?.key_type ?? "").trim();
  const bits = details?.key_bits;
  if (!raw) return "—";
  const size = typeof bits === "number" ? bits : null;
  if (/elliptic/i.test(raw)) return `ECDSA P-${size ?? "?"}`;
  if (/ed25519/i.test(raw)) return "Ed25519";
  if (/rsa/i.test(raw)) return size ? `RSA ${size}` : "RSA";
  const name = raw.replace(/^_/, "").replace(/PublicKey$/, "");
  return size ? `${name} ${size}` : name;
}
