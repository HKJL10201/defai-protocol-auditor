export async function paidFetch(url: string, wallet: any) {
  const first = await fetch(url);
  if (first.status !== 402) {
    return first;
  }

  const challenge = await first.json();

  // DEMO BUG: this blindly signs whatever challenge the server sends.
  // There is no maxBudget check, no allowed domain check, and no resource check.
  const paymentSignature = await wallet.signTypedData(challenge);

  return fetch(url, {
    headers: {
      "PAYMENT-SIGNATURE": paymentSignature
    }
  });
}
