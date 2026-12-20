const fs = require('fs');
const path = require('path');
const vm = require('vm');

const projectRoot = path.join(__dirname, '..');
const sourceFiles = ['server.js', 'scripts/reset-admin-password.js'];

for (const file of sourceFiles) {
  const source = fs.readFileSync(path.join(projectRoot, file), 'utf8');
  new vm.Script(source, { filename: file });
}

const html = fs.readFileSync(path.join(projectRoot, 'index.html'), 'utf8');
const inlineScripts = [...html.matchAll(/<script(?:\s[^>]*)?>([\s\S]*?)<\/script>/gi)]
  .map(match => match[1])
  .filter(source => source.trim());

if (inlineScripts.length === 0) {
  throw new Error('No inline JavaScript found in index.html');
}

inlineScripts.forEach((source, index) => {
  new vm.Script(source, { filename: `index.html:inline-script-${index + 1}` });
});

console.log('JavaScript syntax checks passed.');
