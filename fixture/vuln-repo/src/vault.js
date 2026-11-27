// vault.js — deliberately vulnerable fixture code for Sentinel's demo.
// DO NOT use this pattern in production. It contains three known bugs:
//  1. Reentrancy: withdraw() calls the receiver's callback BEFORE updating
//     the balance (checks-effects-interactions violated).
//  2. Missing access control: setFee() changes contract state and anyone
//     can call it.
//  3. Unchecked external call: notifyExternal() ignores the result of the
//     external call.

export class Vault {
  constructor() {
    this.balances = new Map();
    this.fee = 0;
    this.owner = 'deployer';
  }

  deposit(user, amount) {
    const prev = this.balances.get(user) ?? 0;
    this.balances.set(user, prev + amount);
    return this.balances.get(user);
  }

  balanceOf(user) {
    return this.balances.get(user) ?? 0;
  }

  // BUG 1 (reentrancy): external callback runs before the balance update,
  // so a malicious receiver can re-enter withdraw() and drain the vault.
  async withdraw(user, amount, onReceive) {
    if (this.balanceOf(user) < amount) throw new Error('insufficient balance');
    if (onReceive) await onReceive(amount);
    this.balances.set(user, this.balanceOf(user) - amount);
    return amount;
  }

  // BUG 2 (missing access control): anyone can change the fee.
  setFee(newFee) {
    this.fee = newFee;
    return this.fee;
  }

  // BUG 3 (unchecked external call): the result of the external call is
  // ignored, so a failed notification looks like a success.
  async notifyExternal(endpoint, payload) {
    await fetch(endpoint, { method: 'POST', body: JSON.stringify(payload) });
  }
}
