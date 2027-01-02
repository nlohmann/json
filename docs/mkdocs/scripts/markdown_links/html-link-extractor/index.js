'use strict';

// markdown-link-check uses the npm package html-link-extractor to collect the
// links of a page. That package depends on cheerio, whose dependencies
// (css-what, domutils, parse5) have known vulnerabilities and no compatible
// fixed versions. This replacement needs only an HTML parser; package.json
// overrides the npm package with it.

const { Parser } = require('htmlparser2');

// the attribute with the link for each tag, as in html-link-extractor 1.0.5
const attributes = new Map([
    ['a', 'href'], ['area', 'href'], ['link', 'href'],
    ['audio', 'src'], ['embed', 'src'], ['iframe', 'src'], ['input', 'src'],
    ['img', 'src'], ['source', 'src'], ['track', 'src'], ['video', 'src'],
]);

module.exports = function htmlLinkExtractor(html) {
    const links = [];
    const parser = new Parser({
        onopentag(name, attribs) {
            const link = attribs[attributes.get(name)];
            if (link) {
                links.push(link);
            }
        },
    });
    parser.end(html);
    return links;
};
