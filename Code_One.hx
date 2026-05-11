package;

import haxe.Int64;
import sys.FileSystem;
import sys.io.File;
import sys.io.Process;

class Code_One {
  static var DOC_SERVICE_ASSETS:Array<String> = [
    'index.html',
    'weeb3_secure_vault.js',
    'weeb3_secure_vault_bg.wasm'
  ];

  static var NON_SERVICE_DOC_ARTIFACTS:Array<String> = [
    '.gitignore',
    'vault.html',
    'weeb3_secure_client.js',
    'weeb3_tempauth_worker.js',
    'package.json',
    'LICENSE',
    'weeb3_secure_vault.d.ts',
    'weeb3_secure_vault_bg.wasm.d.ts'
  ];

  static var NON_SERVICE_STATIC_ARTIFACTS:Array<String> = [
    '.gitignore',
    'vault.html',
    'weeb3_secure_client.js',
    'weeb3_tempauth_worker.js',
    'package.json',
    'README.md',
    'LICENSE',
    'weeb3_secure_vault.d.ts',
    'weeb3_secure_vault_bg.wasm.d.ts'
  ];

  static public function smax_init():Void {
    var count:Int64 = 0;
    var w1:String = './hax/chronicl.dt';
    var w2:String = './hax/featuring.dt';
    var w3:String = './hax/ohio.note';

    ensure_dir('./hax');
    ensure_dir('./docs');
    ensure_dir('./static');

    clientele('rustup', ['update'], count);
    clientele('rustup', ['target', 'add', 'wasm32-unknown-unknown'], count);
    clientele('cargo', ['update'], count);

    var build:Array<Bool> = [false];
    var wbuild:Array<Bool> = [false];
    var test:Array<Bool> = [false];
    var wtest:Array<Bool> = [false];

    clientele('cargo', ['test'], count, test);

    var old_rustflags = Sys.getEnv('RUSTFLAGS');
    Sys.putEnv('RUSTFLAGS', '--cfg getrandom_backend="wasm_js"');

    clientele('cargo', ['fix', '--target', 'wasm32-unknown-unknown', '--allow-staged', '--allow-dirty'], count);
    clientele('cargo', ['build', '--target', 'wasm32-unknown-unknown'], count, build);
    clientele('wasm-pack', ['test', '--headless', '--firefox'], count, wtest);
    clientele('wasm-pack', [
      '-v',
      'build',
      '--target', 'web',
      '--out-dir', 'static',
      '--out-name', 'weeb3_secure_vault'
    ], count, wbuild);

    if (old_rustflags == null) {
      Sys.putEnv('RUSTFLAGS', '');
    } else {
      Sys.putEnv('RUSTFLAGS', old_rustflags);
    }

    if (test[0] && build[0] && wtest[0] && wbuild[0]) {
      remove_non_service_static_artifacts();
      copy_docs_assets();

      var mist = gitcoal(w1);
      var dome = gitcoal(w2);
      temporas(w3);

      clientele('git', ['checkout', '-b', 'feature-$dome'], count);
      clientele('git', ['add', '.'], count);
      clientele('git', ['commit', '-m', 'Commit number $mist'], count);
      clientele('git', ['push', 'origin', 'feature-$dome'], count);
      clientele('git', ['checkout', 'main'], count);

      var merge:Array<Bool> = [false];
      clientele('git', ['merge', 'feature-$dome'], count, merge);
      if (merge[0]) {
        clientele('git', ['push', 'origin', 'main'], count);
      }
    } else {
      trace('Skipping docs copy, number bump, feature branch, merge, and push because tests or build failed.');
    }
  }

  static public function copy_docs_assets():Void {
    ensure_dir('./docs');
    remove_non_service_docs_artifacts();

    for (asset in DOC_SERVICE_ASSETS) {
      copy_doc_asset(asset);
    }
  }

  static public function copy_doc_asset(asset:String):Void {
    var source = './static/' + asset;
    var destination = './docs/' + asset;

    if (!FileSystem.exists(source)) {
      throw 'Missing service asset: ' + source;
    }

    File.copy(source, destination);
    trace('Copied service asset: ' + source + ' -> ' + destination);
  }

  static public function remove_non_service_static_artifacts():Void {
    for (asset in NON_SERVICE_STATIC_ARTIFACTS) {
      var path = './static/' + asset;
      if (FileSystem.exists(path) && !FileSystem.isDirectory(path)) {
        FileSystem.deleteFile(path);
        trace('Removed non-service static artifact: ' + path);
      }
    }
  }

  static public function remove_non_service_docs_artifacts():Void {
    for (asset in NON_SERVICE_DOC_ARTIFACTS) {
      var path = './docs/' + asset;
      if (FileSystem.exists(path) && !FileSystem.isDirectory(path)) {
        FileSystem.deleteFile(path);
        trace('Removed non-service docs artifact: ' + path);
      }
    }
  }

  static public function clientele(crx:String, ?arx:Array<String>, ?count:Int64, ?really:Array<Bool>):String {
    if (arx == null) arx = [];
    trace('Executing: $crx $arx');

    var process_4 = new Process(crx, arx);
    var bounce = '';
    var message = '';

    try {
      bounce = process_4.stdout.readAll().toString();
    } catch (e:Dynamic) {
      bounce = '';
    }

    try {
      message = process_4.stderr.readAll().toString();
    } catch (e:Dynamic) {
      message = '';
    }

    if (bounce != '') {
      trace('Announcement: ' + bounce);
    }

    var exit = process_4.exitCode();
    process_4.close();

    if (exit != 0) {
      trace('Warning/Error: Cannot execute process_$count $process_4' + message);
      if (really != null) {
        really[0] = false;
      }
      return bounce;
    }

    if (message != '') {
      trace('Notice: ' + message);
    }

    if (really != null) {
      really[0] = true;
    }
    return bounce;
  }

  static public function temporas(?oh:String):Void {
    var fame = DateTools.format(Date.now(), 'Year::%Y::|::Month::%m::|::Day::%d::|::Hour::%H::|::Minute::%M::|::Second::%S::');
    trace('Current::' + fame);
    if (oh != null) {
      if (!FileSystem.exists(oh)) {
        File.saveContent(oh, '');
      }
      if (FileSystem.exists(oh)) {
        var output = File.append(oh, false);
        output.writeString(fame + '\n');
        output.close();
      }
    }
  }

  static public function gitcoal(jxmd:String):Int {
    if (!FileSystem.exists(jxmd)) {
      File.saveContent(jxmd, '0');
    }
    var kxmd = StringTools.trim(File.getContent(jxmd));
    var chr0n = Std.parseInt(kxmd);
    if (chr0n == null) {
      chr0n = 0;
    }
    chr0n++;
    File.saveContent(jxmd, Std.string(chr0n));
    return chr0n;
  }

  static public function ensure_dir(path:String):Void {
    if (!FileSystem.exists(path)) {
      FileSystem.createDirectory(path);
    }
  }
}
