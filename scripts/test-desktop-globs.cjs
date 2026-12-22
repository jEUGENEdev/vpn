'use strict';
// Exercise the actual matcher used by electron-builder, including its upgraded
// minimatch dependency. Keep the adversarial compilation in a bounded process.
const assert = require('node:assert/strict');
const path = require('node:path');
const {createRequire} = require('node:module');
const {spawnSync} = require('node:child_process');
const test = require('node:test');
const root = path.resolve(__dirname, '..');
const desktopRequire = createRequire(path.join(root, 'apps/desktop/package.json'));
const builderRequire = createRequire(desktopRequire.resolve('app-builder-lib/package.json'));
const minimatchPath = builderRequire.resolve('minimatch');
const pattern = Array(18).fill('a/**/../b').join('/');
const result = spawnSync(process.execPath, ['-e', `
  const {Minimatch} = require(${JSON.stringify(minimatchPath)});
  require('node:assert/strict').throws(
    () => new Minimatch(${JSON.stringify(pattern)}, {optimizationLevel: 2}),
    {name: 'RangeError', message: /too many patterns/});
`], {encoding: 'utf8', timeout: 3000});
assert.ifError(result.error);
assert.equal(result.status, 0, result.stderr);

const {FileMatcher} = desktopRequire('app-builder-lib/out/fileMatcher');
const matcher = new FileMatcher(root, path.join(root, 'build/glob-fixture'), x => x,
  ['main.cjs', 'preload.cjs', 'package.json', 'assets/**/*', '!assets/**/*.key']);
const patterns = [];
matcher.computeParsedPatterns(patterns);
const {Minimatch} = builderRequire('minimatch');
assert.ok(patterns.every(pattern => pattern instanceof Minimatch));
const filter = matcher.createFilter();
const file = {isDirectory: () => false};
for (const name of ['main.cjs', 'preload.cjs', 'package.json', 'assets/agent.exe']) {
  assert.equal(filter(path.join(root, name), file), true, name);
}
for (const name of ['notarize.cjs', 'node_modules/picomatch/index.js', 'assets/private.key']) {
  assert.equal(filter(path.join(root, name), file), false, name);
}
console.log('PASS: bounded glob compilation and Electron payload filtering');

test('macOS packaging uses the reviewed XML-only plist API', async () => {
  const plist = builderRequire('plist');
  assert.equal(plist.parseBinary, undefined);
  const {parsePlistFile} = desktopRequire('app-builder-lib/out/util/plist');
  const agent = await parsePlistFile(path.join(root, 'packaging/macos/dev.linevpn.agent.plist'));
  assert.equal(agent.Label, 'dev.linevpn.agent');
  assert.deepEqual(plist.parse(plist.build(agent)), agent);
  // @electron/universal imports the default export, unlike app-builder-lib.
  const {pathToFileURL} = require('node:url');
  const universalRequire = createRequire(builderRequire.resolve('@electron/universal'));
  const {default: universalPlist} = await import(pathToFileURL(universalRequire.resolve('plist')).href);
  assert.equal(universalPlist, plist);
});

// The renderer must actually ship with the app: it no longer loads code from
// the service's loopback port. Exercise the builder's real cross-directory copy.
test('copy and archive the desktop renderer', async () => {
  const fs = require('node:fs');
  const {getFileMatchers, copyFiles} = desktopRequire('app-builder-lib/out/fileMatcher');
  const destination = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'set-payload-'));
  try {
    const appDir = path.join(root, 'apps/desktop');
    const config = desktopRequire('./package.json').build;
    const matchers = getFileMatchers(config, 'files', destination, {
      defaultSrc: appDir, macroExpander: x => x, customBuildOptions: {},
      globalOutDir: path.join(appDir, 'dist'),
    });
    await copyFiles(matchers, null, false);
    for (const name of ['index.html', 'app.js', 'style.css', 'traffic.js', 'activity.js', 'icon.png']) {
      assert.deepEqual(fs.readFileSync(path.join(destination, 'ui', name)),
        fs.readFileSync(path.join(root, 'internal/ui/client', name)), name);
    }
    for (const name of ['main.cjs', 'preload.cjs', 'control.cjs', 'branding/set.png', 'branding/tray.png']) {
      assert.ok(fs.statSync(path.join(destination, name)).isFile(), name);
    }
    assert.ok(!fs.existsSync(path.join(destination, 'node_modules')));
    console.log('PASS: Electron payload contains the installed renderer, control bridge and icons');

    // An incremental build can leave both generations in assets.
    const staging = path.join(destination, 'staging');
    const assets = path.join(staging, 'assets');
    fs.mkdirSync(assets, {recursive: true});
    const expected = ['set-agent.exe', 'THIRD_PARTY_NOTICES.txt', 'Uninstall-LineVPN.command'];
    for (const name of [...expected, 'linevpn-agent.exe', 'linevpn-agent']) {
      fs.writeFileSync(path.join(assets, name), name);
    }
    const resources = path.join(destination, 'resources');
    await copyFiles(getFileMatchers(config, 'extraResources', resources, {
      defaultSrc: staging, macroExpander: x => x, customBuildOptions: {},
      globalOutDir: path.join(staging, 'dist'),
    }), null, false);
    assert.deepEqual(fs.readdirSync(path.join(resources, 'agent')).sort(), expected.sort());
    console.log('PASS: Electron excludes old workers and retains the notices and macOS uninstaller');

    // Cover the directory-based ASAR API and the builder's tar API.
    const asar = builderRequire('@electron/asar');
    const tar = builderRequire('tar');
    const archive = path.join(destination, 'ui.asar');
    await asar.createPackage(path.join(destination, 'ui'), archive);
    const bundle = path.join(destination, 'ui.tar.gz');
    await tar.create({file: bundle, cwd: destination, gzip: true}, ['ui.asar']);
    const extracted = fs.mkdtempSync(path.join(destination, 'extracted-'));
    await tar.extract({file: bundle, cwd: extracted});
    assert.deepEqual(asar.extractFile(path.join(extracted, 'ui.asar'), 'index.html'),
      fs.readFileSync(path.join(destination, 'ui', 'index.html')));
    console.log('PASS: the Electron renderer survives ASAR and tar round trips');
  } finally { fs.rmSync(destination, {recursive: true, force: true}); }
});
