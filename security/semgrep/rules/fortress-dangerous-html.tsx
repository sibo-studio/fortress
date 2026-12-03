declare const cmsHtml: string;
declare function sanitizeHtml(html: string): string;

export function Unsafe() {
  // ruleid: fortress-dangerous-html
  return <div dangerouslySetInnerHTML={{ __html: cmsHtml }} />;
}

export function Safe() {
  // ok: fortress-dangerous-html
  return <div dangerouslySetInnerHTML={{ __html: sanitizeHtml(cmsHtml) }} />;
}

export function Plain() {
  // ok: fortress-dangerous-html
  return <div>{cmsHtml}</div>;
}
