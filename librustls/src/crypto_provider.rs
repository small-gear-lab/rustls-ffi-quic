use std::sync::Arc;

use libc::size_t;

use rustls::SupportedCipherSuite;
#[cfg(feature = "aws-lc-rs")]
use rustls::crypto::aws_lc_rs;
use rustls::crypto::hash::{Context as HashContext, HashAlgorithm};
#[cfg(feature = "ring")]
use rustls::crypto::ring;
use rustls::crypto::{CryptoProvider, hpke};
use rustls::pki_types::PrivateKeyDer;
use rustls::pki_types::pem::PemObject;
use rustls::sign::SigningKey;

use crate::cipher::rustls_supported_ciphersuite;
use crate::error::{map_error, rustls_result};
use crate::ffi::{
    Castable, OwnershipArc, OwnershipBox, OwnershipRef, free_arc, free_box, set_arc_mut_ptr,
    set_boxed_mut_ptr, to_boxed_mut_ptr, try_clone_arc, try_mut_from_ptr, try_mut_from_ptr_ptr,
    try_ref_from_ptr, try_ref_from_ptr_ptr, try_slice, try_slice_mut, try_take,
};
use crate::panic::ffi_panic_boundary;

/// A `rustls_crypto_provider` builder.
pub struct rustls_crypto_provider_builder {
    _private: [u8; 0],
}

impl Castable for rustls_crypto_provider_builder {
    type Ownership = OwnershipBox;
    type RustType = Option<CryptoProviderBuilder>;
}

/// A builder for customizing a `CryptoProvider`. Can be used to install a process-wide default.
#[derive(Debug)]
pub struct CryptoProviderBuilder {
    base: Arc<CryptoProvider>,
    cipher_suites: Vec<SupportedCipherSuite>,
}

impl CryptoProviderBuilder {
    fn build_provider(self) -> CryptoProvider {
        let cipher_suites = match self.cipher_suites.is_empty() {
            true => self.base.cipher_suites.clone(),
            false => self.cipher_suites,
        };

        // Unfortunately we can't use the `..` syntax to fill in the rest of the provider
        // fields, because we're working with `Arc<CryptoProvider>` as the base,
        // not `CryptoProvider`.
        // TODO(#450): once MSRV is 1.76+, use `Arc::unwrap_or_clone`.
        CryptoProvider {
            cipher_suites,
            kx_groups: self.base.kx_groups.clone(),
            signature_verification_algorithms: self.base.signature_verification_algorithms,
            secure_random: self.base.secure_random,
            key_provider: self.base.key_provider,
        }
    }
}

/// Constructs a new `rustls_crypto_provider_builder` using the process-wide default crypto
/// provider as the base crypto provider to be customized.
///
/// When this function returns `RUSTLS_RESULT_OK`, a pointer to the
/// `rustls_crypto_provider_builder` is written to `builder_out`. It returns
/// `RUSTLS_RESULT_NO_DEFAULT_CRYPTO_PROVIDER` if no provider has been registered and
/// the crate features do not select a single built-in provider.
///
/// The caller owns the returned `rustls_crypto_provider_builder` and must free it using
/// `rustlsq_crypto_provider_builder_free`.
///
/// On error, `builder_out` is unchanged.
#[deprecated(
    since = "0.15.8",
    note = "use `rustlsq_crypto_provider_builder_new_with_base()`"
)]
#[no_mangle]
pub extern "C" fn rustlsq_crypto_provider_builder_new_from_default(
    builder_out: *mut *mut rustls_crypto_provider_builder,
) -> rustls_result {
    ffi_panic_boundary! {
        let provider_out = try_mut_from_ptr_ptr!(builder_out);

        let base = match get_default_or_install_from_crate_features() {
            Some(provider) => provider,
            None => return rustls_result::NoDefaultCryptoProvider,
        };

        set_boxed_mut_ptr(
            provider_out,
            Some(CryptoProviderBuilder {
                base,
                cipher_suites: Vec::default(),
            }),
        );

        rustls_result::Ok
    }
}

/// Constructs a new `rustls_crypto_provider_builder` using the given `rustls_crypto_provider`
/// as the base crypto provider to be customized.
///
/// The caller owns the returned `rustls_crypto_provider_builder` and must free it using
/// `rustlsq_crypto_provider_builder_free`.
///
/// This function does not take ownership of `base`. The builder retains its own
/// reference.
///
/// Customize the cipher suites with `rustlsq_crypto_provider_builder_set_cipher_suites`,
/// then call `rustlsq_crypto_provider_builder_build` and pass the resulting provider
/// to the config and verifier builders.
#[no_mangle]
pub extern "C" fn rustlsq_crypto_provider_builder_new_with_base(
    base: *const rustls_crypto_provider,
) -> *mut rustls_crypto_provider_builder {
    ffi_panic_boundary! {
        to_boxed_mut_ptr(Some(CryptoProviderBuilder {
            base: try_clone_arc!(base),
            cipher_suites: Vec::default(),
        }))
    }
}

/// Customize the supported ciphersuites of the `rustls_crypto_provider_builder`.
///
/// Returns an error if the builder has already been built. Overwrites any previously
/// set ciphersuites.
#[no_mangle]
pub extern "C" fn rustlsq_crypto_provider_builder_set_cipher_suites(
    builder: *mut rustls_crypto_provider_builder,
    cipher_suites: *const *const rustls_supported_ciphersuite,
    cipher_suites_len: size_t,
) -> rustls_result {
    ffi_panic_boundary! {
        let builder = try_mut_from_ptr!(builder);
        let builder = match builder {
            Some(builder) => builder,
            None => return rustls_result::AlreadyUsed,
        };

        let cipher_suites = try_slice!(cipher_suites, cipher_suites_len);
        let mut supported_cipher_suites = Vec::new();
        for cs in cipher_suites {
            let cs = *cs;
            let cs = try_ref_from_ptr!(cs);
            supported_cipher_suites.push(*cs);
        }

        builder.cipher_suites = supported_cipher_suites;
        rustls_result::Ok
    }
}

/// Builds a `rustls_crypto_provider` from the builder and returns it. Returns an error if the
/// builder has already been built.
///
/// The `rustls_crypto_provider_builder` builder is consumed and should not be used
/// for further calls, except to `rustlsq_crypto_provider_builder_free`. The caller must
/// still free the builder after a successful build.
///
/// On `RUSTLS_RESULT_OK`, `provider_out` receives a provider owned by the caller, which must
/// eventually be freed with `rustlsq_crypto_provider_free`. On error, `provider_out` is unchanged.
#[no_mangle]
pub extern "C" fn rustlsq_crypto_provider_builder_build(
    builder: *mut rustls_crypto_provider_builder,
    provider_out: *mut *const rustls_crypto_provider,
) -> rustls_result {
    ffi_panic_boundary! {
        let builder = try_mut_from_ptr!(builder);
        set_arc_mut_ptr(
            try_ref_from_ptr_ptr!(provider_out),
            try_take!(builder).build_provider(),
        );
        rustls_result::Ok
    }
}

/// Builds a `rustls_crypto_provider` from the builder and sets it as the
/// process-wide default crypto provider.
///
/// Afterward, the default provider can be retrieved using `rustlsq_crypto_provider_default`.
///
/// This can only be done once per process, and will return an error if a
/// default provider has already been set, or if the builder has already been built.
///
/// The `rustls_crypto_provider_builder` builder is consumed and should not be used
/// for further calls, except to `rustlsq_crypto_provider_builder_free`. The caller must
/// still free the builder after a successful build.
#[deprecated(
    since = "0.15.8",
    note = "use `rustlsq_crypto_provider_builder_build()` and pass the provider explicitly"
)]
#[no_mangle]
pub extern "C" fn rustlsq_crypto_provider_builder_build_as_default(
    builder: *mut rustls_crypto_provider_builder,
) -> rustls_result {
    let builder = try_mut_from_ptr!(builder);
    match try_take!(builder).build_provider().install_default() {
        Ok(_) => rustls_result::Ok,
        Err(_) => rustls_result::AlreadyUsed,
    }
}

/// Free the `rustls_crypto_provider_builder`.
///
/// Calling with `NULL` is fine.
/// Must not be called twice with the same value.
#[no_mangle]
pub extern "C" fn rustlsq_crypto_provider_builder_free(
    builder: *mut rustls_crypto_provider_builder,
) {
    ffi_panic_boundary! {
        free_box(builder);
    }
}

/// Return the `rustls_crypto_provider` backed by the `*ring*` cryptography library.
///
/// The caller owns the returned `rustls_crypto_provider` and must free it using
/// `rustlsq_crypto_provider_free`.
#[no_mangle]
#[cfg(feature = "ring")]
#[allow(deprecated)]
#[deprecated(since = "0.15.8", note = "no support for post-quantum algorithms")]
pub extern "C" fn rustlsq_ring_crypto_provider() -> *const rustls_crypto_provider {
    ffi_panic_boundary! {
        Arc::into_raw(Arc::new(ring::default_provider())) as *const rustls_crypto_provider
    }
}

/// Return the `rustls_crypto_provider` backed by the `aws-lc-rs` cryptography library.
///
/// The caller owns the returned `rustls_crypto_provider` and must free it using
/// `rustlsq_crypto_provider_free`.
#[no_mangle]
#[cfg(feature = "aws-lc-rs")]
pub extern "C" fn rustlsq_aws_lc_rs_crypto_provider() -> *const rustls_crypto_provider {
    ffi_panic_boundary! {
        Arc::into_raw(Arc::new(aws_lc_rs::default_provider())) as *const rustls_crypto_provider
    }
}

/// Return a `rustls_crypto_provider` that uses FIPS140-3 approved cryptography.
///
/// Using this function expresses in your code that you require FIPS-approved cryptography,
/// and will not compile if you make a mistake with cargo features.
///
/// See the upstream [rustls FIPS documentation][FIPS] for more information.
///
/// The caller owns the returned `rustls_crypto_provider` and must free it using
/// `rustlsq_crypto_provider_free`.
///
/// [FIPS]: https://docs.rs/rustls/latest/rustls/manual/_06_fips/index.html
#[no_mangle]
#[cfg(feature = "fips")]
pub extern "C" fn rustlsq_default_fips_provider() -> *const rustls_crypto_provider {
    ffi_panic_boundary! {
        Arc::into_raw(Arc::new(rustls::crypto::default_fips_provider()))
            as *const rustls_crypto_provider
    }
}

/// Retrieve a pointer to the process default `rustls_crypto_provider`.
///
/// This may return `NULL` if no process default provider has been set using
/// `rustlsq_crypto_provider_builder_build_as_default`.
///
/// The caller owns the returned `rustls_crypto_provider` and must free it with
/// `rustlsq_crypto_provider_free`.
#[deprecated(
    since = "0.15.8",
    note = "construct a crypto provider and pass it explicitly"
)]
#[no_mangle]
pub extern "C" fn rustlsq_crypto_provider_default() -> *const rustls_crypto_provider {
    ffi_panic_boundary! {
        match CryptoProvider::get_default() {
            Some(provider) => Arc::into_raw(provider.clone()) as *const rustls_crypto_provider,
            None => core::ptr::null(),
        }
    }
}

/// A C representation of a Rustls
/// [`CryptoProvider`](https://docs.rs/rustls/latest/rustls/crypto/struct.CryptoProvider.html).
pub struct rustls_crypto_provider {
    _private: [u8; 0],
}

impl Castable for rustls_crypto_provider {
    type Ownership = OwnershipArc;
    type RustType = CryptoProvider;
}

/// Returns the number of cipher suites the `rustls_crypto_provider` supports.
///
/// Valid indices for `rustlsq_crypto_provider_ciphersuites_get` range from 0 (inclusive) to the
/// returned length (exclusive).
///
/// This function will return 0 if the `provider` is NULL.
#[no_mangle]
pub extern "C" fn rustlsq_crypto_provider_ciphersuites_len(
    provider: *const rustls_crypto_provider,
) -> usize {
    ffi_panic_boundary! {
        try_clone_arc!(provider).cipher_suites.len()
    }
}

/// Retrieve a pointer to a supported cipher suite of the `rustls_crypto_provider`.
///
/// This function will return NULL if the `provider` is NULL, or if the index is out of bounds
/// with respect to `rustlsq_crypto_provider_ciphersuites_len`.
///
/// The lifetime of the returned `rustls_supported_ciphersuite` is equal to the lifetime of the
/// `provider` and should not be used after the `provider` is freed. The returned pointer is
/// borrowed and must not be freed.
#[no_mangle]
pub extern "C" fn rustlsq_crypto_provider_ciphersuites_get(
    provider: *const rustls_crypto_provider,
    index: usize,
) -> *const rustls_supported_ciphersuite {
    ffi_panic_boundary! {
        match try_clone_arc!(provider).cipher_suites.get(index) {
            Some(ciphersuite) => ciphersuite as *const SupportedCipherSuite as *const _,
            None => core::ptr::null(),
        }
    }
}

/// Load a private key from the provided PEM content using the crypto provider.
///
/// `private_key` must point to a buffer of `private_key_len` bytes, containing
/// a PEM-encoded private key. The exact formats supported will differ based on
/// the crypto provider in use. The default providers support PKCS#1, PKCS#8 or
/// SEC1 formats.
///
/// When this function returns `RUSTLS_RESULT_OK`, a pointer to a `rustls_signing_key`
/// is written to `signing_key_out`. The caller owns the returned `rustls_signing_key`
/// and must free it with `rustlsq_signing_key_free`.
///
/// The function copies the private key data and does not retain `private_key`. On error,
/// `signing_key_out` is unchanged.
#[no_mangle]
pub extern "C" fn rustlsq_crypto_provider_load_key(
    provider: *const rustls_crypto_provider,
    private_key: *const u8,
    private_key_len: size_t,
    signing_key_out: *mut *mut rustls_signing_key,
) -> rustls_result {
    ffi_panic_boundary! {
        let provider = try_clone_arc!(provider);
        let private_key_pem = try_slice!(private_key, private_key_len);
        let signing_key_out = try_mut_from_ptr_ptr!(signing_key_out);

        let private_key_der = match PrivateKeyDer::from_pem_slice(private_key_pem) {
            Ok(der) => der,
            Err(_) => return rustls_result::PrivateKeyParseError,
        };

        let private_key = match provider.key_provider.load_private_key(private_key_der) {
            Ok(key) => key,
            Err(e) => return map_error(e),
        };

        set_boxed_mut_ptr(signing_key_out, private_key);
        rustls_result::Ok
    }
}

/// Write `len` bytes of cryptographically secure random data to `buff` using the crypto provider.
///
/// `buff` must point to a buffer of at least `len` bytes. The caller maintains ownership
/// of the buffer.
///
/// Returns `RUSTLS_RESULT_OK` on success, or `RUSTLS_RESULT_GET_RANDOM_FAILED` on failure.
#[no_mangle]
pub extern "C" fn rustlsq_crypto_provider_random(
    provider: *const rustls_crypto_provider,
    buff: *mut u8,
    len: size_t,
) -> rustls_result {
    ffi_panic_boundary! {
        match try_clone_arc!(provider)
            .secure_random
            .fill(try_slice_mut!(buff, len))
        {
            Ok(_) => rustls_result::Ok,
            Err(_) => rustls_result::GetRandomFailed,
        }
    }
}

/// Returns true if the `rustls_crypto_provider` is operating in FIPS mode.
///
/// This covers only the cryptographic parts of FIPS approval. There are also
/// TLS protocol-level recommendations made by NIST. You should prefer to call
/// `rustlsq_client_config_fips` or `rustlsq_server_config_fips` which take these
/// into account.
#[no_mangle]
pub extern "C" fn rustlsq_crypto_provider_fips(provider: *const rustls_crypto_provider) -> bool {
    ffi_panic_boundary! {
        try_ref_from_ptr!(provider).fips()
    }
}

/// Frees the `rustls_crypto_provider`.
///
/// Calling with `NULL` is fine.
/// Must not be called twice with the same value.
#[no_mangle]
pub extern "C" fn rustlsq_crypto_provider_free(provider: *const rustls_crypto_provider) {
    ffi_panic_boundary! {
        free_arc(provider);
    }
}

/// Returns the number of cipher suites the default process-wide crypto provider supports.
///
/// Valid indices for `rustlsq_default_crypto_provider_ciphersuites_get` range from 0 (inclusive)
/// to the returned length (exclusive).
///
/// This function will return 0 if no process-wide default `rustls_crypto_provider` is available.
#[deprecated(
    since = "0.15.8",
    note = "use `rustlsq_crypto_provider_ciphersuites_len()`"
)]
#[no_mangle]
pub extern "C" fn rustlsq_default_crypto_provider_ciphersuites_len() -> usize {
    ffi_panic_boundary! {
        match get_default_or_install_from_crate_features() {
            Some(provider) => provider.cipher_suites.len(),
            None => return 0,
        }
    }
}

/// Retrieve a pointer to a supported cipher suite of the default process-wide crypto provider.
///
/// This function returns NULL if no process-wide default provider is available or if `index` is
/// out of bounds with respect to `rustlsq_default_crypto_provider_ciphersuites_len`.
///
/// The lifetime of the returned `rustls_supported_ciphersuite` is static, as the process-wide
/// default provider lives for as long as the process. The returned pointer is borrowed and must
/// not be freed.
#[deprecated(
    since = "0.15.8",
    note = "use `rustlsq_crypto_provider_ciphersuites_get()`"
)]
#[no_mangle]
pub extern "C" fn rustlsq_default_crypto_provider_ciphersuites_get(
    index: usize,
) -> *const rustls_supported_ciphersuite {
    ffi_panic_boundary! {
        let default_provider = match get_default_or_install_from_crate_features() {
            Some(provider) => provider,
            None => return core::ptr::null(),
        };
        match default_provider.cipher_suites.get(index) {
            Some(ciphersuite) => ciphersuite as *const SupportedCipherSuite as *const _,
            None => core::ptr::null(),
        }
    }
}

/// Write `len` bytes of cryptographically secure random data to `buff` using the process-wide
/// default crypto provider.
///
/// `buff` must point to a buffer of at least `len` bytes. The caller maintains ownership
/// of the buffer.
///
/// Returns `RUSTLS_RESULT_OK` on success, and one of `RUSTLS_RESULT_NO_DEFAULT_CRYPTO_PROVIDER`
/// or `RUSTLS_RESULT_GET_RANDOM_FAILED` on failure.
#[deprecated(since = "0.15.8", note = "use `rustlsq_crypto_provider_random()`")]
#[no_mangle]
pub extern "C" fn rustlsq_default_crypto_provider_random(
    buff: *mut u8,
    len: size_t,
) -> rustls_result {
    ffi_panic_boundary! {
        match get_default_or_install_from_crate_features() {
            Some(provider) => match provider.secure_random.fill(try_slice_mut!(buff, len)) {
                Ok(_) => rustls_result::Ok,
                Err(_) => rustls_result::GetRandomFailed,
            },
            None => rustls_result::NoDefaultCryptoProvider,
        }
    }
}

/// The length in bytes of a SHA-256 digest, the size of the buffer that
/// `rustlsq_sha256_context_finish` writes.
pub const RUSTLS_SHA256_DIGEST_LEN: size_t = 32;

/// An incremental SHA-256 computation, made by `rustlsq_crypto_provider_sha256_start`.
pub struct rustls_sha256_context {
    _private: [u8; 0],
}

impl Castable for rustls_sha256_context {
    type Ownership = OwnershipBox;
    // `None` once `rustlsq_sha256_context_finish` has taken the computation.
    type RustType = Option<Box<dyn HashContext>>;
}

/// Start a SHA-256 computation with the hash of `provider`.
///
/// When this function returns `RUSTLS_RESULT_OK`, a pointer to the `rustls_sha256_context` is
/// written to `ctx_out`. Feed it with `rustlsq_sha256_context_update`, get the digest with
/// `rustlsq_sha256_context_finish`, and free it with `rustlsq_sha256_context_free` (also after
/// `finish`, and when the computation is given up). The context does not keep `provider`: it can
/// be freed once this function has returned.
///
/// Returns `RUSTLS_RESULT_NULL_PARAMETER` for a `NULL` argument, and `RUSTLS_RESULT_GENERAL` when
/// the provider has no SHA-256 (it has one in the TLS 1.3 cipher suites of the `aws-lc-rs` and
/// `ring` providers). On error, `ctx_out` is unchanged.
///
/// rustls-ffi has no call for a hash by itself: this uses the hash of the TLS 1.3 cipher suites
/// of the provider.
#[no_mangle]
pub extern "C" fn rustlsq_crypto_provider_sha256_start(
    provider: *const rustls_crypto_provider,
    ctx_out: *mut *mut rustls_sha256_context,
) -> rustls_result {
    ffi_panic_boundary! {
        let provider = try_clone_arc!(provider);
        let ctx_out = try_mut_from_ptr_ptr!(ctx_out);
        sha256_start(&provider, ctx_out)
    }
}

/// Start a SHA-256 computation with the hash of the process-wide default crypto provider.
///
/// As `rustlsq_crypto_provider_sha256_start`, with the default provider. Returns
/// `RUSTLS_RESULT_NO_DEFAULT_CRYPTO_PROVIDER` when there is no default provider.
#[deprecated(since = "0.15.8", note = "use `rustlsq_crypto_provider_sha256_start()`")]
#[no_mangle]
pub extern "C" fn rustlsq_default_crypto_provider_sha256_start(
    ctx_out: *mut *mut rustls_sha256_context,
) -> rustls_result {
    ffi_panic_boundary! {
        let ctx_out = try_mut_from_ptr_ptr!(ctx_out);
        let Some(provider) = get_default_or_install_from_crate_features() else {
            return rustls_result::NoDefaultCryptoProvider;
        };
        sha256_start(&provider, ctx_out)
    }
}

/// The SHA-256 of the TLS 1.3 cipher suites of `provider`, started, into `ctx_out`.
fn sha256_start(
    provider: &CryptoProvider,
    ctx_out: &mut *mut rustls_sha256_context,
) -> rustls_result {
    let sha256 = provider.cipher_suites.iter().find_map(|suite| {
        let hash = suite.tls13()?.common.hash_provider;
        (hash.algorithm() == HashAlgorithm::SHA256).then_some(hash)
    });
    match sha256 {
        Some(hash) => {
            set_boxed_mut_ptr(ctx_out, Some(hash.start()));
            rustls_result::Ok
        }
        None => rustls_result::General,
    }
}

/// Add the `len` bytes at `input` to the computation.
///
/// `input` must not be `NULL`, also when `len` is 0. Returns `RUSTLS_RESULT_NULL_PARAMETER` for a
/// `NULL` argument, and `RUSTLS_RESULT_ALREADY_USED` after `rustlsq_sha256_context_finish`.
#[no_mangle]
pub extern "C" fn rustlsq_sha256_context_update(
    ctx: *mut rustls_sha256_context,
    input: *const u8,
    len: size_t,
) -> rustls_result {
    ffi_panic_boundary! {
        let ctx = try_mut_from_ptr!(ctx);
        let input = try_slice!(input, len);
        match ctx {
            Some(ctx) => {
                ctx.update(input);
                rustls_result::Ok
            }
            None => rustls_result::AlreadyUsed,
        }
    }
}

/// Write the digest to `out`, which must point to a buffer of at least
/// `RUSTLS_SHA256_DIGEST_LEN` (32) bytes, and end the computation: the `rustls_sha256_context`
/// still has to be freed, and cannot be used for another computation.
///
/// Returns `RUSTLS_RESULT_NULL_PARAMETER` for a `NULL` argument, and
/// `RUSTLS_RESULT_ALREADY_USED` when called twice.
#[no_mangle]
pub extern "C" fn rustlsq_sha256_context_finish(
    ctx: *mut rustls_sha256_context,
    out: *mut u8,
) -> rustls_result {
    ffi_panic_boundary! {
        let ctx = try_mut_from_ptr!(ctx);
        let out = try_slice_mut!(out, RUSTLS_SHA256_DIGEST_LEN);
        let ctx = try_take!(ctx);
        out.copy_from_slice(ctx.finish().as_ref());
        rustls_result::Ok
    }
}

/// Free the `rustls_sha256_context`.
///
/// Calling with `NULL` is fine.
/// Must not be called twice with the same value.
#[no_mangle]
pub extern "C" fn rustlsq_sha256_context_free(ctx: *mut rustls_sha256_context) {
    ffi_panic_boundary! {
        free_box(ctx);
    }
}

/// A signing key that can be used to construct a certified key.
// NOTE: we box cast an arc over the dyn trait per the pattern described
//   in our docs[0] for dynamically sized types.
//   [0]: <https://github.com/rustls/rustls-ffi/blob/main/CONTRIBUTING.md#dynamically-sized-types>
pub struct rustls_signing_key {
    _private: [u8; 0],
}

impl Castable for rustls_signing_key {
    type Ownership = OwnershipBox;
    type RustType = Arc<dyn SigningKey>;
}

impl rustls_signing_key {
    /// Frees the `rustls_signing_key`. This is safe to call with a `NULL` argument, but
    /// must not be called twice with the same value.
    #[no_mangle]
    pub extern "C" fn rustlsq_signing_key_free(signing_key: *mut rustls_signing_key) {
        ffi_panic_boundary! {
            free_box(signing_key);
        }
    }
}

/// A collection of supported Hybrid Public Key Encryption (HPKE) suites.
///
/// `rustls_hpke` can be provided to `rustlsq_client_config_builder_enable_ech` and
/// `rustlsq_client_config_builder_enable_ech_grease()` to customize a
/// `rustls_client_config_builder` to use Encrypted Client Hello (ECH).
pub struct rustls_hpke {
    _private: [u8; 0],
}

impl Castable for rustls_hpke {
    type Ownership = OwnershipRef;
    type RustType = Hpke;
}

pub(crate) struct Hpke {
    pub(crate) suites: &'static [&'static dyn hpke::Hpke],
}

impl Hpke {
    /// Chooses a random supported HPKE suite and generates a throw-away public key.
    ///
    /// Returns both the selected Rustls `hpke::Hpke` suite and the `hpke::HpkePublicKey`
    /// or `None` if an error occurs.
    pub(crate) fn grease_public_key(
        &self,
        provider: &CryptoProvider,
    ) -> Option<(&'static dyn hpke::Hpke, hpke::HpkePublicKey)> {
        let num_suites = self.suites.len();
        if num_suites == 0 {
            return None;
        }
        debug_assert!(num_suites < u32::MAX as usize);

        let mut buf = [0u8; 4];
        let threshold = u32::MAX - (u32::MAX % num_suites as u32);
        let suite = loop {
            provider.secure_random.fill(&mut buf).ok()?;
            let value = u32::from_ne_bytes(buf);
            if value < threshold {
                break self.suites[value as usize / (threshold as usize / num_suites)];
            }
        };

        let pk = suite.generate_key_pair().map(|pair| pair.0).ok()?;
        Some((suite, pk))
    }
}

#[cfg(feature = "aws-lc-rs")]
static AWS_LC_RS_HPKE: &Hpke = &Hpke {
    suites: aws_lc_rs::hpke::ALL_SUPPORTED_SUITES,
};

/// Returns a pointer to the supported `rustls_hpke` Hybrid Public Key Encryption (HPKE)
/// suites, or `NULL` if HPKE is not supported.
///
/// HPKE is only supported with the `aws-lc-rs` cryptography provider.
///
/// The returned pointer has a static lifetime equal to that of the program and does not
/// need to be freed.
#[no_mangle]
pub extern "C" fn rustlsq_supported_hpke() -> *const rustls_hpke {
    ffi_panic_boundary! {
        #[cfg(feature = "aws-lc-rs")]
        {
            AWS_LC_RS_HPKE as *const _ as _
        }
        #[cfg(not(feature = "aws-lc-rs"))]
        {
            core::ptr::null()
        }
    }
}

pub(crate) fn get_default_or_install_from_crate_features() -> Option<Arc<CryptoProvider>> {
    // If a process-wide default has already been installed, return it.
    if let Some(provider) = CryptoProvider::get_default() {
        return Some(provider.clone());
    }

    // Ignore the error resulting from us losing a race to install the default,
    // and accept the outcome.
    let _ = provider_from_crate_features()?.install_default();

    // Safety: we can unwrap safely here knowing we've just set the default, or
    // lost a race to something else setting the default.
    Some(CryptoProvider::get_default().unwrap().clone())
}

fn provider_from_crate_features() -> Option<CryptoProvider> {
    // Provider default is unambiguously aws-lc-rs
    #[cfg(all(feature = "aws-lc-rs", not(feature = "ring")))]
    {
        return Some(aws_lc_rs::default_provider());
    }

    // Provider default is unambiguously ring
    #[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
    #[allow(deprecated)]
    {
        return Some(ring::default_provider());
    }

    // Both features activated - no clear default provider based on
    // crate features.
    #[allow(unreachable_code)]
    None
}

#[cfg(all(test, not(miri), any(feature = "aws-lc-rs", feature = "ring")))]
mod tests {
    use std::ptr;

    use crate::rustls_result;

    use super::*;

    /// Simple smoketest of CSRNG fill with specific provider.
    #[test]
    fn random_data() {
        let provider = crate::ffi::to_arc_const_ptr(provider_from_crate_features().unwrap());

        // NULL buffer should return an error.
        let result = rustlsq_crypto_provider_random(provider, ptr::null_mut(), 1337);
        assert_eq!(result, rustls_result::NullParameter);

        let mut buff = vec![0; 32];

        // NULL provider should return an error and not touch buff.
        let result = rustlsq_crypto_provider_random(ptr::null(), buff.as_mut_ptr(), buff.len());
        assert_eq!(buff, vec![0; 32]);
        assert_eq!(result, rustls_result::NullParameter);

        // Proper parameters should return OK and overwrite the buffer.
        let result = rustlsq_crypto_provider_random(provider, buff.as_mut_ptr(), buff.len());
        assert_eq!(result, rustls_result::Ok);
        assert_ne!(buff, vec![0; 32]);
        rustlsq_crypto_provider_free(provider);
    }

    /// Simple smoketest of CSRNG fill with default provider.
    #[test]
    #[expect(deprecated, reason = "exercise the process-default provider API")]
    fn default_random_data() {
        // NULL buffer should return an error.
        let result = rustlsq_default_crypto_provider_random(ptr::null_mut(), 1337);
        assert_eq!(result, rustls_result::NullParameter);

        let mut buff = vec![0; 32];

        // Proper parameters should return OK and overwrite the buffer.
        let result = rustlsq_default_crypto_provider_random(buff.as_mut_ptr(), buff.len());
        assert_eq!(result, rustls_result::Ok);
        assert_ne!(buff, vec![0; 32]);
    }

    /// Run a SHA-256 computation over `chunks` with the hash of the `aws-lc-rs` provider and return
    /// the digest in hex.
    #[cfg(feature = "aws-lc-rs")]
    fn sha256_hex(chunks: &[&[u8]]) -> String {
        let provider = rustlsq_aws_lc_rs_crypto_provider();
        let mut ctx = ptr::null_mut();
        assert_eq!(
            rustlsq_crypto_provider_sha256_start(provider, &mut ctx),
            rustls_result::Ok
        );
        // The context does not keep the provider.
        rustlsq_crypto_provider_free(provider);
        assert!(!ctx.is_null());
        for chunk in chunks {
            // An empty slice still needs a non-NULL pointer.
            let result = rustlsq_sha256_context_update(ctx, chunk.as_ptr(), chunk.len());
            assert_eq!(result, rustls_result::Ok);
        }
        let mut out = [0u8; 32];
        assert_eq!(
            rustlsq_sha256_context_finish(ctx, out.as_mut_ptr()),
            rustls_result::Ok
        );
        // The computation is over, but the context is still there to be freed.
        assert_eq!(
            rustlsq_sha256_context_update(ctx, b"x".as_ptr(), 1),
            rustls_result::AlreadyUsed
        );
        assert_eq!(
            rustlsq_sha256_context_finish(ctx, out.as_mut_ptr()),
            rustls_result::AlreadyUsed
        );
        rustlsq_sha256_context_free(ctx);
        out.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// SHA-256 of the `aws-lc-rs` provider against known digests (FIPS 180-2 examples), in one
    /// piece and in several.
    #[test]
    #[cfg(feature = "aws-lc-rs")]
    fn provider_sha256() {
        let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert_eq!(sha256_hex(&[b"abc"]), abc);
        assert_eq!(sha256_hex(&[b"a", b"", b"bc"]), abc);
        assert_eq!(
            sha256_hex(&[b""]),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(&[b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"]),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // More than one block of 64 bytes, in pieces that do not line up with the blocks.
        let a = vec![b'a'; 1_000_000];
        let pieces: Vec<&[u8]> = a.chunks(997).collect();
        assert_eq!(
            sha256_hex(&pieces),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    /// The deprecated start with the default provider gives the same digest, and a `NULL`
    /// provider is refused.
    #[test]
    #[cfg(feature = "aws-lc-rs")]
    fn default_sha256_and_null_provider() {
        let mut ctx = ptr::null_mut();
        #[allow(deprecated)]
        let result = rustlsq_default_crypto_provider_sha256_start(&mut ctx);
        assert_eq!(result, rustls_result::Ok);
        let mut out = [0u8; 32];
        assert_eq!(
            rustlsq_sha256_context_update(ctx, b"abc".as_ptr(), 3),
            rustls_result::Ok
        );
        assert_eq!(
            rustlsq_sha256_context_finish(ctx, out.as_mut_ptr()),
            rustls_result::Ok
        );
        rustlsq_sha256_context_free(ctx);
        let hex: String = out.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, sha256_hex(&[b"abc"]));

        let mut ctx = ptr::null_mut();
        assert_eq!(
            rustlsq_crypto_provider_sha256_start(ptr::null(), &mut ctx),
            rustls_result::NullParameter
        );
        assert!(ctx.is_null());
    }

    #[test]
    #[cfg(feature = "aws-lc-rs")]
    fn sha256_null_parameters() {
        let provider = rustlsq_aws_lc_rs_crypto_provider();
        assert_eq!(
            rustlsq_crypto_provider_sha256_start(provider, ptr::null_mut()),
            rustls_result::NullParameter
        );
        let mut ctx = ptr::null_mut();
        assert_eq!(
            rustlsq_crypto_provider_sha256_start(provider, &mut ctx),
            rustls_result::Ok
        );
        rustlsq_crypto_provider_free(provider);
        let mut out = [0u8; 32];
        assert_eq!(
            rustlsq_sha256_context_update(ptr::null_mut(), b"a".as_ptr(), 1),
            rustls_result::NullParameter
        );
        assert_eq!(
            rustlsq_sha256_context_update(ctx, ptr::null(), 1),
            rustls_result::NullParameter
        );
        assert_eq!(
            rustlsq_sha256_context_finish(ctx, ptr::null_mut()),
            rustls_result::NullParameter
        );
        assert_eq!(
            rustlsq_sha256_context_finish(ptr::null_mut(), out.as_mut_ptr()),
            rustls_result::NullParameter
        );
        assert_eq!(out, [0; 32]);
        // A computation that is given up is freed without a finish; NULL is fine too.
        rustlsq_sha256_context_free(ctx);
        rustlsq_sha256_context_free(ptr::null_mut());
    }

    #[test]
    #[cfg(feature = "aws-lc-rs")]
    fn test_hpke_aws_lc_rs() {
        let provider = aws_lc_rs::default_provider();

        let hpke = rustlsq_supported_hpke();
        assert!(!hpke.is_null());

        let hpke = try_ref_from_ptr!(hpke);

        // We should be able to pick an HPKE suite and a pubkey for ECH GREASE.
        let (suite, pk) = hpke.grease_public_key(&provider).unwrap();
        // The PK and the suite should be compatible. Setup a sealer to check.
        let (_, _) = suite.setup_sealer(&[0xC0, 0xFF, 0xEE], &pk).unwrap();
    }

    #[test]
    #[cfg(not(feature = "aws-lc-rs"))]
    fn test_hpke_not_aws_lc_rs() {
        assert!(rustlsq_supported_hpke().is_null());
    }
}
