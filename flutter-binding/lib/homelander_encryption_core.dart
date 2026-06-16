import 'dart:convert';
import 'dart:ffi';
import 'dart:io';

import 'package:ffi/ffi.dart';

typedef _CoreCallNative = Pointer<Utf8> Function(Pointer<Utf8>);
typedef _CoreCallDart = Pointer<Utf8> Function(Pointer<Utf8>);
typedef _CoreFreeNative = Void Function(Pointer<Utf8>);
typedef _CoreFreeDart = void Function(Pointer<Utf8>);
typedef _CoreVersionNative = Uint32 Function();
typedef _CoreVersionDart = int Function();

class HomelanderCore {
  HomelanderCore({DynamicLibrary? library}) : _library = library ?? _openLibrary() {
    _call = _library.lookupFunction<_CoreCallNative, _CoreCallDart>(
      'homelander_core_call',
    );
    _free = _library.lookupFunction<_CoreFreeNative, _CoreFreeDart>(
      'homelander_core_free',
    );
    _version = _library.lookupFunction<_CoreVersionNative, _CoreVersionDart>(
      'homelander_core_version',
    );
  }

  final DynamicLibrary _library;
  late final _CoreCallDart _call;
  late final _CoreFreeDart _free;
  late final _CoreVersionDart _version;

  int get version => _version();

  Map<String, dynamic> call(Map<String, dynamic> request) {
    final input = jsonEncode(request).toNativeUtf8();
    final output = _call(input);
    malloc.free(input);
    if (output == nullptr) {
      throw StateError('Rust core returned null');
    }
    final raw = output.toDartString();
    _free(output);
    final decoded = jsonDecode(raw) as Map<String, dynamic>;
    if (decoded['ok'] != true) {
      throw StateError(decoded['error']?.toString() ?? 'Rust core failed');
    }
    final data = decoded['data'];
    if (data is Map<String, dynamic>) {
      return data;
    }
    return {'value': data};
  }

  static DynamicLibrary _openLibrary() {
    if (Platform.isAndroid || Platform.isLinux) {
      return DynamicLibrary.open('libhomelander_encryption_core_ffi_flutter.so');
    }
    return DynamicLibrary.process();
  }
}

