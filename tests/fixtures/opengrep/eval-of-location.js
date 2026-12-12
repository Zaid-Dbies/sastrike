function run() {
  const payload = location.hash.substring(1);
  // ruleid: sastrike.javascript.code-injection.eval-of-location
  eval(payload);
}

function safe() {
  // ok: sastrike.javascript.code-injection.eval-of-location
  eval("1 + 1");
}
