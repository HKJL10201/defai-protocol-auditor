import express from "express";

const app = express();

// DEMO BUG: this looks like a private key hard-coded in source.
const PRIVATE_KEY = "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

app.get("/premium-data", async (req, res) => {
  const paymentSignature = req.header("PAYMENT-SIGNATURE");

  if (!paymentSignature) {
    return res.status(402).json({
      maxAmountRequired: "0.10",
      resource: "/premium-data",
      description: "Access to premium data requires payment.",
      payTo: "0xABCDEF1234567890ABCDEF1234567890ABCDEF12",
      asset: "0xA0b86991C6218b36c1d19D4a2e9Eb0cE3606EB48",
      network: "base-mainnet"
      // DEMO BUG: no nonce, paymentId, expiresAt, or timestamp.
    });
  }

  // DEMO BUG: accepts any PAYMENT-SIGNATURE without verifying EIP-712 data,
  // checking amount/asset/network/resource, or settling/broadcasting payment.
  return res.json({ premiumData: "valuable information" });
});

app.listen(3000);
