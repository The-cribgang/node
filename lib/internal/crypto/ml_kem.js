'use strict';

const {
  kCryptoJobWebCrypto,
  KEMDecapsulateJob,
  KEMEncapsulateJob,
  EVP_PKEY_ML_KEM_512,
  EVP_PKEY_ML_KEM_768,
  EVP_PKEY_ML_KEM_1024,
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

const kMlKemUsages = {
  public: ['encapsulateKey', 'encapsulateBits'],
  private: ['decapsulateKey', 'decapsulateBits'],
};

const kMlKemDescriptor = {
  __proto__: null,
  family: 'ML-KEM',
  jwkUse: 'enc',
  keyUsages: {
    '__proto__': null,
    'ML-KEM-512': kMlKemUsages,
    'ML-KEM-768': kMlKemUsages,
    'ML-KEM-1024': kMlKemUsages,
  },
  nids: {
    '__proto__': null,
    'ML-KEM-512': EVP_PKEY_ML_KEM_512,
    'ML-KEM-768': EVP_PKEY_ML_KEM_768,
    'ML-KEM-1024': EVP_PKEY_ML_KEM_1024,
  },
  privateOnlyPkcs8Lengths: {
    '__proto__': null,
    'ML-KEM-512': 1660,
    'ML-KEM-768': 2428,
    'ML-KEM-1024': 3196,
  },
  seedPkcs8Length: 86,
};

function mlKemGenerateKey(algorithm, extractable, usages) {
  return pqcGenerateKey(kMlKemDescriptor, algorithm, extractable, usages);
}

function mlKemExportKey(key, format) {
  return pqcExportKey(kMlKemDescriptor, key, format);
}

function mlKemImportKey(
  format,
  keyData,
  algorithm,
  extractable,
  usages) {
  return pqcImportKey(
    kMlKemDescriptor, format, keyData, algorithm, extractable, usages);
}

function mlKemEncapsulate(encapsulationKey) {
  if (getCryptoKeyType(encapsulationKey) !== 'public') {
    throw lazyDOMException(`Key must be a public key`, 'InvalidAccessError');
  }

  return jobPromise(() => new KEMEncapsulateJob(
    kCryptoJobWebCrypto,
    getCryptoKeyHandle(encapsulationKey),
    undefined,
    undefined,
    undefined,
    undefined));
}

function mlKemDecapsulate(decapsulationKey, ciphertext) {
  if (getCryptoKeyType(decapsulationKey) !== 'private') {
    throw lazyDOMException(`Key must be a private key`, 'InvalidAccessError');
  }

  return jobPromise(() => new KEMDecapsulateJob(
    kCryptoJobWebCrypto,
    getCryptoKeyHandle(decapsulationKey),
    undefined,
    undefined,
    undefined,
    undefined,
    ciphertext));
}

module.exports = {
  mlKemExportKey,
  mlKemImportKey,
  mlKemEncapsulate,
  mlKemDecapsulate,
  mlKemGenerateKey,
};
