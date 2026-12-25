/// Common schema-1 import validation. Parsing follows [PetPack.parse]; local
/// imports additionally preserve the current Android-compatible strict gate.
/// Market normalization must produce a pack accepted by that same gate.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:archive/archive.dart';
import 'package:image/image.dart' as image;
import 'pet_name_alias.dart';
import 'pet_pack_rules.g.dart';

export 'pet_pack_rules.g.dart';

part 'pet_archive.dart';
part 'pet_json.dart';
part 'pet_png.dart';

class PetValidationException implements Exception {
  const PetValidationException(this.code, [this.path]);
  final String code;
  final String? path;

  @override
  String toString() => 'PetValidationException($code${path == null ? '' : ': $path'})';
}

void _require(bool condition, String code, [String? path]) {
  if (!condition) throw PetValidationException(code, path);
}

