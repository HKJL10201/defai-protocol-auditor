import express from "express";
import { x402PaymentRequired } from "@x402/express-middleware";

const app = express();

app.get(
  "/premium-data",
  x402PaymentRequired({
    amount: "0.10",
    address: process.env.PAY_TO_ADDRESS!,
    assetAddress: "0xA0b86991C6218b36c1d19D4a2e9Eb0cE3606EB48",
    network: "base-mainnet",
  }),
  async (_req, res) => {
    // This handler is intended to run only after valid x402 middleware verification.
    res.json({ premiumData: "valuable information" });
  }
);

app.listen(3000);
