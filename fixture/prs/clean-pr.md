# Add a pure formatting helper

Small, safe change: adds a pure `formatAmount` helper that formats a
number of cents as a dollar string. No state, no network, no side effects.

```diff
diff --git a/src/util.js b/src/util.js
new file mode 100644
--- /dev/null
+++ b/src/util.js
@@ -0,0 +1,8 @@
+export function formatAmount(cents) {
+  if (typeof cents !== 'number' || !Number.isFinite(cents)) {
+    throw new Error('amount must be a finite number');
+  }
+  const dollars = Math.trunc(cents / 100);
+  const remainder = Math.abs(cents % 100);
+  return `$${dollars}.${String(remainder).padStart(2, '0')}`;
+}
```
