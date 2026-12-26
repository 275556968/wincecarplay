// Shared BearSSL settings for the Lockdown and CarKit clients.
    static const uint16_t suites[]={
        BR_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        BR_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        BR_TLS_RSA_WITH_AES_128_GCM_SHA256,
        BR_TLS_RSA_WITH_AES_256_GCM_SHA384
    };
#ifndef KTLS48
    U tlsStart=GetTickCount();
#endif
    br_ssl_client_zero(&w->c);
    br_ssl_engine_set_versions(&w->c.eng,BR_TLS12,BR_TLS12);
    br_ssl_engine_set_suites(&w->c.eng,suites,4);
    br_ssl_engine_set_ec(&w->c.eng,&br_ec_prime_i31);
    br_ssl_engine_set_hash(&w->c.eng,br_sha1_ID,&br_sha1_vtable);
    br_ssl_engine_set_hash(&w->c.eng,br_sha256_ID,&br_sha256_vtable);
    br_ssl_engine_set_hash(&w->c.eng,br_sha384_ID,&br_sha384_vtable);
    br_ssl_engine_set_hash(&w->c.eng,br_sha512_ID,&br_sha512_vtable);
    br_ssl_engine_set_prf_sha256(&w->c.eng,&br_tls12_sha256_prf);
    br_ssl_engine_set_prf_sha384(&w->c.eng,&br_tls12_sha384_prf);
    br_ssl_engine_set_default_aes_gcm(&w->c.eng);
    br_ssl_engine_set_rsavrfy(&w->c.eng,br_rsa_i31_pkcs1_vrfy);
    br_ssl_client_set_rsapub(&w->c,br_rsa_i31_public);
    br_x509_minimal_init(&w->xc,&br_sha256_vtable,&w->rootTa,1);
    br_x509_minimal_set_rsa(&w->xc,br_rsa_i31_pkcs1_vrfy);
    br_x509_minimal_set_hash(&w->xc,br_sha256_ID,&br_sha256_vtable);
    br_x509_minimal_set_hash(&w->xc,br_sha384_ID,&br_sha384_vtable);
    br_x509_minimal_set_hash(&w->xc,br_sha512_ID,&br_sha512_vtable);
    br_x509_minimal_set_time(&w->xc,740000,0);
    br_ssl_engine_set_x509(&w->c.eng,&w->xc.vtable);
    br_ssl_engine_set_buffer(&w->c.eng,w->ioBuf,sizeof(w->ioBuf),1);
#ifdef KTLS48
    br_ssl_engine_inject_entropy(&w->c.eng,w->seed,32);
#else
    br_ssl_engine_inject_entropy(&w->c.eng,w->seed,64);
#endif
    wipe46(w->seed,sizeof(w->seed));
    br_ssl_client_set_single_rsa(&w->c,&w->rootChain,1,&w->rootSk,br_rsa_i31_pkcs1_sign);
