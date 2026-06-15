'use strict';

const {
  MathCeil,
  SafeSet,
  TypedArrayPrototypeGetBuffer,
  Uint8Array,
} = primordials;

const {
  RSACipherJob,
  SignJob,
  kCryptoJobWebCrypto,
  kKeyEncodingPKCS8,
  kKeyEncodingSPKI,
  kKeyFormatDER,
  kKeyTypePrivate,
  kKeyTypePublic,
  kSignJobModeSign,
  kSignJobModeVerify,
  kKeyVariantRSA_OAEP,
  kKeyVariantRSA_SSA_PKCS1_v1_5,
  kWebCryptoCipherEncrypt,
  kWebCryptoKeyFormatPKCS8,
  kWebCryptoKeyFormatSPKI,
  RsaKeyPairGenJob,
  RSA_PKCS1_PSS_PADDING,
} = internalBinding('crypto');

const {
  validateInt32,
} = require('internal/validators');

const {
  bigIntArrayToUnsignedInt,
  getDigestSizeInBytes,
  getUsagesMask,
  getUsagesUnion,
  jobPromise,
  normalizeHashName,
  validateMaxBufferLength,
} = require('internal/crypto/util');

const {
  lazyDOMException,
} = require('internal/util');

const {
  InternalCryptoKey,
  getCryptoKeyAlgorithm,
  getCryptoKeyHandle,
  getCryptoKeyType,
} = require('internal/crypto/keys');

const {
  importDerKey,
  importJwkKey,
  isPublicKeyHandle,
  validateJwk,
  validateJwkAlg,
  validateKeyUsages,
  validateUsagesNotEmpty,
  verifyAcceptableKeyUse,
} = require('internal/crypto/webcrypto_util');

const kRsaKeyUsages = {
  '__proto__': null,
  'RSA-OAEP': {
    public: ['encrypt', 'wrapKey'],
    private: ['decrypt', 'unwrapKey'],
  },
  'RSA-PSS': { public: ['verify'], private: ['sign'] },
  'RSASSA-PKCS1-v1_5': { public: ['verify'], private: ['sign'] },
};

function validateRsaOaepAlgorithm(algorithm) {
  if (algorithm.label !== undefined) {
    validateMaxBufferLength(algorithm.label, 'algorithm.label');
  }
}

function rsaOaepCipher(mode, key, data, algorithm) {
  validateRsaOaepAlgorithm(algorithm);

  const type = mode === kWebCryptoCipherEncrypt ? 'public' : 'private';
  if (getCryptoKeyType(key) !== type) {
    throw lazyDOMException(
      'The requested operation is not valid for the provided key',
      'InvalidAccessError');
  }

  return jobPromise(() => new RSACipherJob(
    kCryptoJobWebCrypto,
    mode,
    getCryptoKeyHandle(key),
    data,
    kKeyVariantRSA_OAEP,
    normalizeHashName(getCryptoKeyAlgorithm(key).hash.name),
    algorithm.label));
}

function rsaKeyGenerate(
  algorithm,
  extractable,
  usages,
) {
  const publicExponentConverted = bigIntArrayToUnsignedInt(algorithm.publicExponent);
  if (publicExponentConverted === undefined) {
    throw lazyDOMException(
      'The publicExponent must be equivalent to an unsigned 32-bit value',
      'OperationError');
  }
  const {
    name,
    modulusLength,
    publicExponent,
    hash,
  } = algorithm;

  const usageSet = validateKeyUsages(
    usages,
    name === 'RSA-OAEP' ?
      ['encrypt', 'decrypt', 'wrapKey', 'unwrapKey'] :
      ['sign', 'verify'],
    name);

  const keyAlgorithm = {
    name,
    modulusLength,
    publicExponent,
    hash,
  };

  if (publicExponentConverted < 3 || publicExponentConverted % 2 === 0) {
    throw lazyDOMException(
      'The operation failed for an operation-specific reason',
      'OperationError');
  }

  let publicUsages;
  let privateUsages;
  switch (name) {
    case 'RSA-OAEP': {
      publicUsages = getUsagesUnion(usageSet, 'encrypt', 'wrapKey');
      privateUsages = getUsagesUnion(usageSet, 'decrypt', 'unwrapKey');
      break;
    }
    default: {
      publicUsages = getUsagesUnion(usageSet, 'verify');
      privateUsages = getUsagesUnion(usageSet, 'sign');
      break;
    }
  }

  validateUsagesNotEmpty(privateUsages);

  return jobPromise(() => new RsaKeyPairGenJob(
    kCryptoJobWebCrypto,
    kKeyVariantRSA_SSA_PKCS1_v1_5,
    modulusLength,
    publicExponentConverted,
    keyAlgorithm,
    getUsagesMask(publicUsages),
    getUsagesMask(privateUsages),
    extractable));
}

function rsaExportKey(key, format) {
  try {
    switch (format) {
      case kWebCryptoKeyFormatSPKI: {
        return TypedArrayPrototypeGetBuffer(
          getCryptoKeyHandle(key).export(kKeyFormatDER, kWebCryptoKeyFormatSPKI));
      }
      case kWebCryptoKeyFormatPKCS8: {
        return TypedArrayPrototypeGetBuffer(
          getCryptoKeyHandle(key).export(kKeyFormatDER, kWebCryptoKeyFormatPKCS8, null, null));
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

function rsaImportKey(
  format,
  keyData,
  algorithm,
  extractable,
  usages) {
  const usagesSet = new SafeSet(usages);
  const allowedUsages = kRsaKeyUsages[algorithm.name];

  let handle;
  switch (format) {
    case 'KeyObjectHandle':
      verifyAcceptableKeyUse(
        algorithm.name,
        usagesSet,
        isPublicKeyHandle(keyData) ? allowedUsages.public : allowedUsages.private);
      handle = keyData;
      break;
    case 'spki':
      verifyAcceptableKeyUse(algorithm.name, usagesSet, allowedUsages.public);
      handle = importDerKey(keyData, kKeyTypePublic, kKeyEncodingSPKI);
      break;
    case 'pkcs8':
      verifyAcceptableKeyUse(algorithm.name, usagesSet, allowedUsages.private);
      handle = importDerKey(keyData, kKeyTypePrivate, kKeyEncodingPKCS8);
      break;
    case 'jwk': {
      const expectedUse = algorithm.name === 'RSA-OAEP' ? 'enc' : 'sig';
      validateJwk(keyData, 'RSA', extractable, usagesSet, expectedUse);

      const expected =
        normalizeHashName(algorithm.hash.name,
                          algorithm.name === 'RSASSA-PKCS1-v1_5' ? normalizeHashName.kContextJwkRsa :
                            algorithm.name === 'RSA-PSS' ? normalizeHashName.kContextJwkRsaPss :
                              normalizeHashName.kContextJwkRsaOaep);
      validateJwkAlg(keyData.alg, expected);

      const isPublic = keyData.d === undefined;
      const keyUsages = isPublic ? allowedUsages.public : allowedUsages.private;
      const keyType = isPublic ? kKeyTypePublic : kKeyTypePrivate;
      verifyAcceptableKeyUse(algorithm.name, usagesSet, keyUsages);
      handle = importJwkKey(keyData, keyType);
      break;
    }
    default:
      return undefined;
  }

  if (handle.getAsymmetricKeyType() !== 'rsa') {
    throw lazyDOMException('Invalid key type', 'DataError');
  }

  const {
    modulusLength,
    publicExponent,
  } = handle.keyDetail({});

  return new InternalCryptoKey(handle, {
    name: algorithm.name,
    modulusLength,
    publicExponent: new Uint8Array(publicExponent),
    hash: algorithm.hash,
  }, getUsagesMask(usagesSet), extractable);
}

function rsaSignVerify(key, data, { saltLength }, signature) {
  const mode = signature === undefined ? kSignJobModeSign : kSignJobModeVerify;
  const type = mode === kSignJobModeSign ? 'private' : 'public';

  if (getCryptoKeyType(key) !== type)
    throw lazyDOMException(`Key must be a ${type} key`, 'InvalidAccessError');

  const algorithm = getCryptoKeyAlgorithm(key);
  if (algorithm.name === 'RSA-PSS') {
    try {
      validateInt32(
        saltLength,
        'algorithm.saltLength',
        0,
        MathCeil((algorithm.modulusLength - 1) / 8) -
          getDigestSizeInBytes(algorithm.hash.name) - 2);
    } catch (err) {
      throw lazyDOMException(
        'The operation failed for an operation-specific reason',
        { name: 'OperationError', cause: err });
    }
  }

  return jobPromise(() => new SignJob(
    kCryptoJobWebCrypto,
    signature === undefined ? kSignJobModeSign : kSignJobModeVerify,
    getCryptoKeyHandle(key),
    undefined,
    undefined,
    undefined,
    undefined,
    data,
    normalizeHashName(algorithm.hash.name),
    saltLength,
    algorithm.name === 'RSA-PSS' ? RSA_PKCS1_PSS_PADDING : undefined,
    undefined,
    undefined,
    signature));
}


module.exports = {
  rsaCipher: rsaOaepCipher,
  rsaExportKey,
  rsaImportKey,
  rsaKeyGenerate,
  rsaSignVerify,
};
