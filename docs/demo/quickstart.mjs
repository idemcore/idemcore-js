import { Idemcore } from "@idemcore/sdk";

const client = new Idemcore(); // reads IDEMCORE_API_KEY
const model = (await client.models())[0].id;

const r = await client.chat("Name the three primary colours. One line.", { model, maxTokens: 32 });
console.log(r.text);
console.log(r.receiptId);

// Verify on this machine: signature, token-log chain, prompt/answer commitments.
const v = await client.verifyLocal(r);
const levels = Object.entries(v.levels).map(([k, l]) => `${k}=${l.ok}`).join(" ");
console.log("verifyLocal ok:", v.ok, levels);
