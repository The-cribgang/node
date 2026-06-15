'use strict';

const {
  SignJob,
  kCryptoJobWebCrypto,
  kSignJobModeSign,
  kSignJobModeVerify,
  EVP_PKEY_ML_DSA_44,
  EVP_PKEY_ML_DSA_65,
  EVP_PKEY_ML_DSA_87,
} = internalBinding('crypto');

const {
  jobPromise,
} = require('internal/crypto/util');

const {
  lazyDOMException,
} = require('internal/util');

const {
  getCryptoKeyHandle,
  getCryptoKeyType,
} = require('internal/crypto/keys');

const {
  pqcExportKey,
  pqcGenerateKey,
  pqcImportKey,
} = require('internal/crypto/pqc');

const kMlDsaUsages = { public: ['verify'], private: ['sign'] };

const kMlDsaDescriptor = {
  __proto__: null,
  family: 'ML-DSA',
  jwkUse: 'sig',
  keyUsages: {
    '__proto__': null,
    'ML-DSA-44': kMlDsaUsages,
    'ML-DSA-65': kMlDsaUsages,
    'ML-DSA-87': kMlDsaUsages,
  },
  nids: {
    '__proto__': null,
    'ML-DSA-44': EVP_PKEY_ML_DSA_44,
    'ML-DSA-65': EVP_PKEY_ML_DSA_65,
    'ML-DSA-87': EVP_PKEY_ML_DSA_87,
  },
  privateOnlyPkcs8Lengths: {
    '__proto__': null,
    'ML-DSA-44': 2588,
    'ML-DSA-65': 4060,
    'ML-DSA-87': 4924,
  },
  seedPkcs8Length: 54,
};

function mlDsaGenerateKey(algorithm, extractable, usages) {
  return pqcGenerateKey(kMlDsaDescriptor, algorithm, extractable, usages);
}

function mlDsaExportKey(key, format) {
  return pqcExportKey(kMlDsaDescriptor, key, format);
}

function mlDsaImportKey(
  format,
  keyData,
  algorithm,
  extractable,
  usages) {
  return pqcImportKey(
    kMlDsaDescriptor, format, keyData, algorithm, extractable, usages);
}

function mlDsaSignVerify(key, data, algorithm, signature) {
  const mode = signature === undefined ? kSignJobModeSign : kSignJobModeVerify;
  const type = mode === kSignJobModeSign ? 'private' : 'public';

  if (getCryptoKeyType(key) !== type)
    throw lazyDOMException(`Key must be a ${type} key`, 'InvalidAccessError');

  return jobPromise(() => new SignJob(
    kCryptoJobWebCrypto,
    mode,
    getCryptoKeyHandle(key),
    undefined,
    undefined,
    undefined,
    undefined,
    data,
    undefined,
    undefined,
    undefined,
    undefined,
    algorithm.context,
    signature));
}

module.exports = {
  mlDsaExportKey,
  mlDsaImportKey,
  mlDsaGenerateKey,
  mlDsaSignVerify,
};
