app.get('/go', function (req, res) {
  const next = req.query.next;
  // ruleid: sastrike.javascript.open-redirect.express-redirect-query
  res.redirect(next);
});

app.get('/home', function (req, res) {
  // ok: sastrike.javascript.open-redirect.express-redirect-query
  res.redirect('/dashboard');
});
