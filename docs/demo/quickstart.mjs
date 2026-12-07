import { Idemcore } from "@idemcore/sdk";

const client = new Idemcore(); // reads IDEMCORE_API_KEY
const model = (await client.models())[0].id;

const r = await client.chat("Name the three primary colours. One line.", { model, maxTokens: 32 });
console.log(r.text);
console.log(r.receiptId);

const { messages, salt, outputTokenIds } = r;
const v = await client.verifyRemote(r.receipt, { messages, salt, outputTokenIds });
console.log("receipt verified:", v.ok);
