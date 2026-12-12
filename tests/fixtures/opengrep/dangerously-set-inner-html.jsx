function Comment(props) {
  const html = props.body;
  // ruleid: sastrike.javascript.xss.dangerously-set-inner-html
  return <div dangerouslySetInnerHTML={{__html: html}} />;
}

function SafeComment(props) {
  // ok: sastrike.javascript.xss.dangerously-set-inner-html
  const html = DOMPurify.sanitize(props.body);
  return <div dangerouslySetInnerHTML={{__html: html}} />;
}

function CourseBanner({ defaultTitle }) {
  const params = new URLSearchParams(window.location.search);
  const banner = params.get('banner') || defaultTitle || '';
  // ruleid: sastrike.javascript.xss.dangerously-set-inner-html
  return <div className="course-banner" dangerouslySetInnerHTML={{ __html: banner }} />;
}

function CourseTitle({ defaultTitle }) {
  const params = new URLSearchParams(window.location.search);
  const label = params.get('label') || defaultTitle || '';
  // ok: sastrike.javascript.xss.dangerously-set-inner-html
  return <h2 className="course-title">{label}</h2>;
}
