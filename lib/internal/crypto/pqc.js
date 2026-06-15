'use strict';

const {
  SafeSet,
  StringPrototypeToLowerCase,
  TypedArrayPrototypeGetBuffer,
  TypedArrayPrototypeGetByteLength,
} = primordials;

const {
  kCryptoJobWebCrypto,
  kKeyEncodingPKCS8,
  kKeyEncodingSPKI,
  kKeyFormatDER,
  kKeyFormatRawPublic,
  kKeyFormatRawSeed,
  kKeyTypePrivate,
  kKeyTypePublic,
  kWebCryptoKeyFormatPKCS8,
  kWebCryptoKeyFormatRaw,
  kWebCryptoKeyFormatSPKI,
  NidKeyPairGenJob,
} = internalBinding('crypto');

const {
  getUsagesMask,
  getUsagesUnion,
  jobPromise,
} = require('internal/crypto/util');

const {
  lazyDOMException,
} = require('internal/util');

const {
  getCryptoKeyHandle,
  getCryptoKeyType,
  InternalCryptoKey,
} = require('internal/crypto/keys');

const {
  importDerKey,
  importJwkKey,
  importRawKey,
  isPublicKeyHandle,
  validateJwk,
  validateKeyUsages,
  validateUsagesNotEmpty,
  verifyAcceptableKeyUse,
} = require('internal/crypto/webcrypto_util');

function pqcGenerateKey(descriptor, algorithm, extractable, usages) {
  const { name } = algorithm;
  const { public: publicAllowed, private: privateAllowed } =
    descriptor.keyUsages[name];

  const usageSet = validateKeyUsages(
    usages,
    [...publicAllowed, ...privateAllowed],
    name);
  const publicUsages = getUsagesUnion(usageSet, ...publicAllowed);
  const privateUsages = getUsagesUnion(usageSet, ...privateAllowed);

  validateUsagesNotEmpty(privateUsages);

  return jobPromise(() => new NidKeyPairGenJob(
    kCryptoJobWebCrypto,
    descriptor.nids[name],
    { name },
    getUsagesMask(publicUsages),
    getUsagesMask(privateUsages),
    extractable));
}

function pqcExportKey(descriptor, key, format) {
  try {
    const handle = getCryptoKeyHandle(key);
    switch (format) {
      case kWebCryptoKeyFormatRaw: {
        return TypedArrayPrototypeGetBuffer(
          getCryptoKeyType(key) === 'private' ?
            handle.rawSeed() :
            handle.rawPublicKey());
      }
      case kWebCryptoKeyFormatSPKI: {
        return TypedArrayPrototypeGetBuffer(
          handle.export(kKeyFormatDER, kWebCryptoKeyFormatSPKI));
      }
      case kWebCryptoKeyFormatPKCS8: {
        const pkcs8 = handle.export(
          kKeyFormatDER, kWebCryptoKeyFormatPKCS8, null, null);
        if (TypedArrayPrototypeGetByteLength(pkcs8) !==
            descriptor.seedPkcs8Length) {
          throw lazyDOMException(
            'The operation failed for an operation-specific reason',
            { name: 'OperationError' });
        }
        return TypedArrayPrototypeGetBuffer(pkcs8);
      }
      default:
        return undefined;
    }
  } catch (err) {
    throw lazyDOMException(
      'The operation failed for an operation-specific reason',
      { name: 'OperationError', cause: err });
  }
}

function pqcImportKey(
  descriptor,
  format,
  keyData,
  algorithm,
  extractable,
  usages) {
  const { name } = algorithm;
  const usagesSet = new SafeSet(usages);
  const allowedUsages = descriptor.keyUsages[name];

  let handle;
  switch (format) {
    case 'KeyObjectHandle':
      verifyAcceptableKeyUse(
        name,
        usagesSet,
        isPublicKeyHandle(keyData) ? allowedUsages.public : allowedUsages.private);
      handle = keyData;
      break;
    case 'spki': {
      verifyAcceptableKeyUse(name, usagesSet, allowedUsages.public);
      handle = importDerKey(keyData, kKeyTypePublic, kKeyEncodingSPKI);
      break;
    }
    case 'pkcs8': {
      verifyAcceptableKeyUse(name, usagesSet, allowedUsages.private);
      if (keyData.byteLength === descriptor.privateOnlyPkcs8Lengths[name]) {
        throw lazyDOMException(
          `Importing an ${descriptor.family} PKCS#8 key without a seed is not supported`,
          'NotSupportedError');
      }
      handle = importDerKey(keyData, kKeyTypePrivate, kKeyEncodingPKCS8);
      break;
    }
    case 'jwk': {
      validateJwk(keyData, 'AKP', extractable, usagesSet, descriptor.jwkUse);

      if (keyData.alg !== name) {
        throw lazyDOMException(
          'JWK "alg" Parameter and algorithm name mismatch', 'DataError');
      }

      const isPublic = keyData.priv === undefined;
      const keyUsages = isPublic ? allowedUsages.public : allowedUsages.private;
      const keyType = isPublic ? kKeyTypePublic : kKeyTypePrivate;
      verifyAcceptableKeyUse(name, usagesSet, keyUsages);
      handle = importJwkKey(keyData, keyType);
      break;
    }
    case 'raw-public': {
      verifyAcceptableKeyUse(name, usagesSet, allowedUsages.public);
      handle = importRawKey(
        keyData, kKeyTypePublic, kKeyFormatRawPublic, name);
      break;
    }
    case 'raw-seed': {
      verifyAcceptableKeyUse(name, usagesSet, allowedUsages.private);
      handle = importRawKey(
        keyData, kKeyTypePrivate, kKeyFormatRawSeed, name);
      break;
    }
    default:
      return undefined;
  }

  if (handle.getAsymmetricKeyType() !== StringPrototypeToLowerCase(name)) {
    throw lazyDOMException('Invalid key type', 'DataError');
  }

  return new InternalCryptoKey(
    handle,
    { name },
    getUsagesMask(usagesSet),
    extractable);
}

module.exports = {
  pqcExportKey,
  pqcGenerateKey,
  pqcImportKey,
};
