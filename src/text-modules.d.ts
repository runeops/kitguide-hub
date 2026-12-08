// H-09: web/*.html and web/*.css are imported as Text modules (wrangler: built-in .html rule plus the wrangler.jsonc
// .css rule; vitest: the ?raw plugin in vitest.config.ts). Each module's default export is the file's text.
declare module "*.html" {
  const text: string;
  export default text;
}
declare module "*.css" {
  const text: string;
  export default text;
}
