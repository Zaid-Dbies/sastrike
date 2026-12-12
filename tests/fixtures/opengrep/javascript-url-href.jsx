function Link(props) {
  // ruleid: sastrike.javascript.xss.javascript-url-href
  return <a href={'javascript:' + props.action}>click</a>;
}

function SafeLink() {
  // ok: sastrike.javascript.xss.javascript-url-href
  return <a href="/safe">click</a>;
}
