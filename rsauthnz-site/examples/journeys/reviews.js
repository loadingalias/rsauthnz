// Answers of `POST /approvals/review`: one card with each kind of field, and for each other name, one value that its
// kind cannot show.
const review = (...operations) => JSON.stringify({
  agent: "agent:test-1",
  expires: 1796222100,
  set: "AAAA",
  operations: operations.map(([title, fields]) => ({ operation: { title, fields } })),
  options: { challenge: "AAAA", rpId: "localhost" },
});
const speed = { label: "Speed", choices: ["Standard", "Instant"], kind: "choice", value: "1" };
const refused = (field) => review(["Payment", [{ label: "Field", ...field }]]);

export const reviews = {
  kinds: review(["Payment", [
    { label: "Amount", unit: "iso4217:EUR", decimals: 2, kind: "amount", value: "123456" },
    { label: "Deposit", unit: "test:ETH", decimals: 18, kind: "amount", value: "18446744073709551615" },
    { label: "Messages", unit: "test:message", unit_label: "messages", kind: "count", value: "9007199254740993" },
    speed,
    { label: "Payee", kind: "iban", value: "DE89370400440532013000" },
    { label: "Invoice", kind: "https", value: "https://pay.example.com:8443/invoices/42?x=1" },
    { label: "Account", kind: "resource", value: "bank:account-1" },
    { label: "Settles", kind: "time", value: "1796221805" },
    { label: "Reference", max: 64, kind: "text", value: "Rent for December" },
    { label: "Message", max: 4096, kind: "lines", value: "Dear Ana,\n\n\tthe rent of December." },
    { label: "File", kind: "content", value: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad:18204" },
    { label: "New text", max: 64, kind: "lines", value: " \n" },
    { label: "Patch", kind: "content", value: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855:0" },
    { label: "Note", max: 64, kind: "text", value: null },
    { label: "Fee", unit: "iso4217:EUR", decimals: 2, kind: "amount", value: null },
  ]], ["Transfer", [{ ...speed, value: "0" }]]),
  number: refused({ unit: "iso4217:EUR", decimals: 2, kind: "amount", value: 123456 }),
  choice: refused({ ...speed, value: "2" }),
  time: refused({ kind: "time", value: "9000000000000" }),
  kind: refused({ kind: "color", value: "red" }),
};

/** An answer of `GET /activity`: a decision about the operation with each kind of field. */
export const activity = JSON.stringify({ activity: [{
  key: "AAAA", action: "rsauthnz:approval.deny", time: 1796221805, client: "Firefox on Linux", agent: "agent:test-1",
  name: "Assistant",
  decision: { status: "denied", reason: "Not this month.", ...JSON.parse(reviews.kinds).operations[0] },
}] });
