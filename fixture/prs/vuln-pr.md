# Add Vault withdraw + fee controls

This PR adds a simple Vault with deposits, withdrawals, a configurable fee,
and an external notification hook.

## Changes

- `src/vault.js`: new Vault class (deposit / withdraw / setFee / notifyExternal)
- `tests/vault.test.js`: tests for the new behavior

## Notes for reviewers

Please review the withdraw flow carefully — the receiver callback runs
during withdrawal.

```diff
diff --git a/src/vault.js b/src/vault.js
new file mode 100644
--- /dev/null
+++ b/src/vault.js
@@ -0,0 +1,45 @@
+export class Vault {
+  constructor() {
+    this.balances = new Map();
+    this.fee = 0;
+    this.owner = 'deployer';
+  }
+
+  deposit(user, amount) {
+    const prev = this.balances.get(user) ?? 0;
+    this.balances.set(user, prev + amount);
+    return this.balances.get(user);
+  }
+
+  balanceOf(user) {
+    return this.balances.get(user) ?? 0;
+  }
+
+  async withdraw(user, amount, onReceive) {
+    if (this.balanceOf(user) < amount) throw new Error('insufficient balance');
+    if (onReceive) await onReceive(amount);
+    this.balances.set(user, this.balanceOf(user) - amount);
+    return amount;
+  }
+
+  setFee(newFee) {
+    this.fee = newFee;
+    return this.fee;
+  }
+
+  async notifyExternal(endpoint, payload) {
+    await fetch(endpoint, { method: 'POST', body: JSON.stringify(payload) });
+  }
+}
```
