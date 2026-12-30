// Dihasilkan dari api/openapi.json oleh npm run api:generate.
export interface paths {
    "/agent/v1/certificates/renew": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Rotasi sertifikat agent */
        post: operations["renewAgentCertificate"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/agent/v1/events:batch": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /**
         * Kirim batch event persisten
         * @description Pusat mengakui ID hanya sesudah commit. Retry event identik menggunakan ID yang sama.
         */
        post: operations["submitAgentEvents"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/agent/v1/git/scans/{id}/result": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Agent melaporkan hasil scan repositori Git */
        post: operations["reportGitScan"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/agent/v1/git/scans/claim": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Agent mengambil lease scan repositori Git */
        post: operations["claimGitScan"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/agent/v1/heartbeat": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Kirim kesehatan agent */
        post: operations["sendHeartbeat"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/agent/v1/jobs/{id}/progress": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Laporkan progres untuk lease aktif */
        post: operations["reportJobProgress"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/agent/v1/jobs/claim": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Ambil lease pekerjaan agent */
        post: operations["claimJob"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/agent/v1/policy": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Ambil revisi kebijakan dan bukti entitlement */
        get: operations["getAgentPolicy"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/agent/v1/protocol": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Versi protokol yang didukung pusat */
        get: operations["getAgentProtocol"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/agent/v1/quarantine/actions/{id}/result": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Laporkan hasil tindakan karantina */
        post: operations["reportQuarantineResult"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/agent/v1/quarantine/actions/claim": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Ambil tindakan karantina yang ditugaskan */
        post: operations["claimQuarantineAction"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/agent/v1/quarantine/inventory": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Laporkan file karantina terverifikasi */
        post: operations["reportQuarantineItem"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/agent/v1/rules": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Ambil paket aturan terpilih */
        get: operations["downloadSignedRules"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/agent/v1/signatures": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Ambil katalog signature hash terpilih */
        get: operations["downloadSignatureCatalog"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/agent/v1/targets/{id}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Baca target milik agent terautentikasi */
        get: operations["getAgentTarget"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/agent/v1/targets/{id}/inventory": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Kirim snapshot komponen untuk target agent aktif */
        post: operations["reportTargetInventory"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/agent/v1/targets/{id}/observations": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Laporkan cakupan dan metadata temuan per file */
        post: operations["reportTargetObservations"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/agent/v1/targets/{id}/validation": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Laporkan hasil uji sandbox dari agent yang ditugaskan */
        post: operations["reportTargetValidation"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/agent/v1/targets/{id}/whitelist/{sha256}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Periksa pengecualian berdasarkan target dan SHA-256 */
        get: operations["checkQuarantineAllowance"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/advisories/sources": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Baca status, freshness, dan riwayat dataset advisori */
        get: operations["listAdvisorySources"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/advisories/sources/{source}/resume": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Lanjutkan pembaruan sumber advisori */
        post: operations["resumeAdvisorySource"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/advisories/sources/{source}/rollback": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Pilih kembali dataset lama dan jeda pembaruan sumber */
        post: operations["rollbackAdvisoryDataset"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/agent-enrollment-tokens": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Buat token pendaftaran sekali pakai */
        post: operations["createEnrollmentToken"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/agent-enrollments": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /**
         * Daftarkan agent dengan CSR
         * @description Gunakan HTTPS dengan verifikasi sertifikat server. Token pendaftaran hanya dapat digunakan sekali.
         */
        post: operations["enrollAgent"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/agents": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Daftar agent dalam instalasi */
        get: operations["listAgents"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/agents/{id}/revoke": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Cabut seluruh sertifikat agent */
        post: operations["revokeAgent"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/audit-events": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Baca riwayat perubahan konfigurasi */
        get: operations["listConfigurationAudit"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/auth/invitations": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Terbitkan token sekali pakai untuk akun baru */
        post: operations["inviteAccount"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/auth/login": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Mulai autentikasi */
        post: operations["createLoginChallenge"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/auth/logout": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Cabut sesi saat ini */
        post: operations["revokeSession"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/auth/mfa/verify": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Verifikasi MFA dan buat sesi */
        post: operations["verifyMfa"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/auth/session": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Periksa sesi terautentikasi */
        get: operations["getSession"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/auth/setup/finish": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Buat akun setelah verifikasi TOTP */
        post: operations["finishAccountSetup"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/auth/setup/start": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Mulai penyiapan akun dengan token */
        post: operations["startAccountSetup"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/auth/users/{id}/targets/{targetId}/grants": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        /** Ganti izin akun pada target */
        put: operations["replaceTargetGrants"];
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/configuration/{scope}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Baca revisi dan nilai konfigurasi efektif */
        get: operations["getConfiguration"];
        /**
         * Ganti override pada cakupan yang dipilih
         * @description expected_version harus cocok dengan revisi aktif beserta tingkat pewarisan. overrides kosong mengembalikan cakupan ke nilai warisan.
         */
        put: operations["saveConfiguration"];
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/configuration/schema": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Katalog pengaturan, batas, cakupan, dan nilai tetap */
        get: operations["getConfigurationSchema"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/findings": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Daftar temuan pada target yang dapat dibaca */
        get: operations["listFindings"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/git/agents/{agentId}/allowlist": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Baca allowlist host Git agent */
        get: operations["getGitAgentAllowlist"];
        /** Ganti allowlist host Git agent */
        put: operations["updateGitAgentAllowlist"];
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/git/agents/{agentId}/known-hosts": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Baca known_hosts SSH agent */
        get: operations["getGitAgentKnownHosts"];
        /** Ganti known_hosts SSH agent yang dikirim lewat lease mTLS */
        put: operations["updateGitAgentKnownHosts"];
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/git/credentials": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Daftar metadata kredensial Git aktif */
        get: operations["listGitCredentials"];
        put?: never;
        /** Simpan kredensial Git terenkripsi */
        post: operations["createGitCredential"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/git/credentials/{id}/revoke": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Cabut kredensial Git yang tidak dipakai */
        post: operations["revokeGitCredential"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/git/credentials/{id}/rotate": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Rotasi secret kredensial Git */
        post: operations["rotateGitCredential"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/git/findings": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Daftar temuan repositori Git yang terdeduplikasi */
        get: operations["listGitFindings"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/git/findings/{id}/occurrences": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Riwayat occurrence temuan Git */
        get: operations["listGitFindingOccurrences"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/git/findings/{id}/plan": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        /** Simpan rencana perbaikan temuan Git */
        put: operations["saveGitFindingPlan"];
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/git/findings/{id}/status": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Ubah status triase temuan repositori Git */
        post: operations["updateGitFindingStatus"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/git/notifications": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Daftar notifikasi rencana perbaikan Git */
        get: operations["listGitPlanNotices"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/git/notifications/{id}/read": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Tandai notifikasi rencana Git dibaca */
        post: operations["readGitPlanNotice"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/git/repositories": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Daftar repositori Git aktif */
        get: operations["listGitRepositories"];
        put?: never;
        /** Daftarkan repositori Git untuk agent */
        post: operations["createGitRepository"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/git/repositories/{id}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Baca metadata repositori Git */
        get: operations["getGitRepository"];
        /** Ubah metadata dan jadwal repositori Git */
        put: operations["updateGitRepository"];
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/git/repositories/{id}/disable": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Nonaktifkan repositori Git */
        post: operations["disableGitRepository"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/git/repositories/{id}/grants": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Daftar hak akses operator repositori Git */
        get: operations["listGitGrants"];
        /** Atur hak akses operator repositori Git */
        put: operations["setGitGrants"];
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/git/repositories/{id}/pr-reports": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Riwayat laporan PR GitHub/GitLab/Bitbucket */
        get: operations["listGitPRReports"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/git/repositories/{id}/pr-reports/{scanId}/retry": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Antrikan ulang laporan PR */
        post: operations["retryGitPRReport"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/git/repositories/{id}/scans": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Daftar scan repositori Git */
        get: operations["listGitScans"];
        put?: never;
        /** Antrikan scan pohon terkini atau riwayat commit repositori Git */
        post: operations["createGitScan"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/git/repositories/{id}/scans/{scanId}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Baca status scan dan temuan repositori Git */
        get: operations["getGitScan"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/git/repositories/{id}/scans/{scanId}/cancel": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Batalkan scan repositori Git yang menunggu atau berjalan */
        post: operations["cancelGitScan"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/git/repositories/{id}/scans/{scanId}/retry": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Antrikan ulang scan repositori Git terminal dengan ref dan mode yang sama */
        post: operations["retryGitScan"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/git/repositories/{id}/test": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Antrikan scan uji koneksi repositori Git */
        post: operations["testGitRepository"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/git/repositories/{id}/webhook": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Aktifkan atau rotasi kunci webhook PR repositori Git */
        post: operations["enableGitWebhook"];
        /** Nonaktifkan webhook PR repositori Git */
        delete: operations["disableGitWebhook"];
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/git/repositories/{id}/webhooks": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Daftar pengiriman webhook Git terbaru */
        get: operations["listGitWebhookDeliveries"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/git/repositories/{id}/webhooks/{deliveryId}/retry": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Antrikan ulang scan dari pengiriman webhook tersimpan */
        post: operations["retryGitWebhookDelivery"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/git/summary": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Ringkasan metrik scan repositori Git */
        get: operations["getGitScanSummary"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/git/webhooks/{id}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /**
         * Terima webhook push/pull_request GitHub, GitLab, Bitbucket, atau generik dengan HMAC/token dan perlindungan replay
         * @description GitHub: X-Hub-Signature-256 atau X-HeemalScan-Signature (sha256=HMAC-SHA256(body)) dan X-GitHub-Delivery. GitLab: X-Gitlab-Token dan X-Gitlab-Event-UUID. Bitbucket: X-Hub-Signature dan X-Request-UUID. Generik: X-HeemalScan-Signature dan X-HeemalScan-Delivery; X-HeemalScan-Timestamp opsional wajib dalam 5 menit bila diisi.
         */
        post: operations["receiveGitWebhook"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/jobs": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Daftar pekerjaan pada target yang dapat dibaca */
        get: operations["listJobs"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/jobs/{id}/cancel": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Ajukan pembatalan pekerjaan */
        post: operations["requestCancellation"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/licenses": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Lihat status lisensi dan kuota */
        get: operations["licenseStatus"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/licenses/activate": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Aktifkan lisensi dengan kode sekali pakai */
        post: operations["activateLicense"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/licenses/import": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Impor lisensi bertanda tangan */
        post: operations["importLicense"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/licenses/revocations": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Impor bukti revokasi bertanda tangan */
        post: operations["importLicenseRevocation"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/notification-channels": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Daftar saluran notifikasi dan pengiriman terbaru */
        get: operations["listNotificationChannels"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/notification-channels/{id}/delete": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Hapus saluran beserta riwayat pengirimannya */
        post: operations["deleteNotificationChannel"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/notification-channels/{id}/rotate-secret": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Buat kunci HMAC webhook baru */
        post: operations["rotateNotificationSecret"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/notification-channels/{id}/test": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Kirim pesan uji ke saluran */
        post: operations["testNotificationChannel"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/notification-channels/{id}/update": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /**
         * Ubah saluran notifikasi
         * @description Kata sandi SMTP kosong mempertahankan nilai lama. Jenis saluran tidak dapat diubah.
         */
        post: operations["updateNotificationChannel"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/notification-channels/create": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /**
         * Buat saluran notifikasi
         * @description Untuk webhook, kunci HMAC dibuat server dan hanya dikembalikan sekali.
         */
        post: operations["createNotificationChannel"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/quarantine": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Daftar file karantina agent */
        get: operations["listQuarantineItems"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/quarantine/{id}/actions": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Ajukan tindakan atas file karantina */
        post: operations["requestQuarantineAction"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/remediation-plans": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Simpan rencana tindak lanjut */
        post: operations["createRemediationPlan"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/scans": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Antrekan pemeriksaan */
        post: operations["requestScan"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/system/status": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Status dashboard dan komponen */
        get: operations["getSystemStatus"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/targets": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Daftar target yang dapat dibaca */
        get: operations["listTargets"];
        put?: never;
        /** Daftarkan direktori target */
        post: operations["createTarget"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/targets/{id}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Baca metadata target */
        get: operations["getTarget"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/targets/{id}/disable": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Nonaktifkan target dan ajukan pembatalan pekerjaan */
        post: operations["disableTarget"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/targets/{id}/inventory": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Baca snapshot komponen pada target */
        get: operations["getTargetInventory"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/targets/{id}/remediation-notifications/{notice}/read": {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["schemas"]["Id"];
                notice: components["schemas"]["Id"];
            };
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Tandai notifikasi pribadi telah dibaca */
        post: operations["markRemediationNotificationRead"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/targets/{id}/remediation-plans": {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["schemas"]["Id"];
            };
            cookie?: never;
        };
        /** Lihat rencana perbaikan target */
        get: operations["listTargetRemediationPlans"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/targets/{id}/remediation-plans/{finding}": {
        parameters: {
            query?: never;
            header?: never;
            path: {
                finding: components["schemas"]["Id"];
                id: components["schemas"]["Id"];
            };
            cookie?: never;
        };
        get?: never;
        /** Ubah rencana dengan versi terkini */
        put: operations["updateTargetRemediationPlan"];
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/targets/{id}/vulnerabilities": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Baca pencocokan advisori dan dukungan runtime untuk target */
        get: operations["getTargetVulnerabilities"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/update-packages/import": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Impor paket advisori Ed25519 yang dipercaya */
        post: operations["importAdvisoryPackage"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/updates": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Lihat rilis tersimpan */
        get: operations["listSignedUpdates"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/updates/{id}/download": {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["schemas"]["Id"];
            };
            cookie?: never;
        };
        /** Unduh paket software bertanda tangan */
        get: operations["downloadStagedSoftware"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/updates/import": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Verifikasi dan impor .hsupdate */
        post: operations["importSignedUpdate"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/updates/rollback": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Pilih ulang paket tersimpan */
        post: operations["rollbackSignedUpdate"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/uploads": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Daftar upload milik akun */
        get: operations["listDashboardUploads"];
        put?: never;
        /** Unggah file ke staging privat */
        post: operations["uploadForScan"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/uploads/{id}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Detail hasil upload */
        get: operations["getDashboardUpload"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/uploads/{id}/blob": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Unduh file privat sebagai lampiran */
        get: operations["downloadDashboardUpload"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/uploads/{id}/preview": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Pratinjau teks sebagai JSON */
        get: operations["previewDashboardUpload"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/whitelist": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Daftar pengecualian hash per target */
        get: operations["listWhitelistEntries"];
        put?: never;
        /** Buat pengecualian hash per target */
        post: operations["createWhitelistEntry"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/v1/whitelist/{id}/revoke": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Cabut pengecualian hash */
        post: operations["revokeWhitelistEntry"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/health/live": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Status proses HTTP */
        get: operations["getLiveness"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/health/maintenance": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Barrier pemeliharaan paket pada listener dashboard */
        get: operations["getMaintenanceState"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/health/ready": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Kesiapan komponen pusat */
        get: operations["getReadiness"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
}
export type webhooks = Record<string, never>;
export interface components {
    schemas: {
        AccountInvitation: {
            login: string;
            /** @enum {string} */
            role: "admin" | "operator" | "viewer";
        };
        AdvisoryDataset: {
            data_at: components["schemas"]["DateTime"];
            id: components["schemas"]["Id"];
            imported_at: components["schemas"]["DateTime"];
            /** @enum {string} */
            origin: "online" | "offline";
            record_count: number;
            sha256: components["schemas"]["Sha256"];
            signed_update_manifest?: components["schemas"]["UpdateManifest"];
        };
        AdvisoryRollback: {
            dataset_id: components["schemas"]["Id"];
            expected_active_id: components["schemas"]["Id"];
        };
        AdvisorySourceStatus: {
            active_dataset_id?: components["schemas"]["Id"];
            datasets: components["schemas"]["AdvisoryDataset"][];
            /** @enum {string} */
            ecosystem: "Packagist" | "Go" | "PyPI" | "npm" | "Ubuntu:26.04:LTS";
            last_attempt_at?: components["schemas"]["DateTime"];
            last_error?: string;
            last_success_at?: components["schemas"]["DateTime"];
            /** @enum {string} */
            name: "osv-go" | "osv-npm" | "osv-packagist" | "osv-pypi" | "ubuntu-2604-oci";
            next_check_at?: components["schemas"]["DateTime"];
            paused: boolean;
            stale: boolean;
        };
        AdvisoryStatus: {
            offline_import: boolean;
            online: boolean;
            sources: components["schemas"]["AdvisorySourceStatus"][];
        };
        AgentEntitlement: {
            assignment_proof: string;
            checked_at: components["schemas"]["DateTime"];
            installation_public_key: string;
            license_envelope: string;
            revocation?: string;
        };
        AgentEvent: components["schemas"]["JobResultEvent"] | components["schemas"]["ScheduledResultEvent"];
        /** @enum {string} */
        AgentEventKind: "job_result" | "scheduled_result";
        AgentMetrics: {
            cpu_percent?: number;
            disk_free_bytes?: number;
            local_backlog?: number;
            memory_used_percent?: number;
        };
        AgentPage: {
            items: components["schemas"]["AgentSummary"][];
            next_cursor?: components["schemas"]["Id"];
        };
        AgentPolicy: {
            entitlement: {
                assignment_proof: string;
                license_envelope: string;
            };
            revision: components["schemas"]["Version"];
            settings: Record<string, never>;
        };
        AgentSummary: {
            /** @enum {string} */
            health: "unknown" | "online" | "degraded" | "stale";
            id: components["schemas"]["Id"];
            last_heartbeat_at?: components["schemas"]["DateTime"];
            metrics?: components["schemas"]["AgentMetrics"];
            name: string;
            queued_scans: number;
            revoked_at?: components["schemas"]["DateTime"];
            version: string;
        };
        AgentTarget: {
            id: components["schemas"]["Id"];
            /** @enum {string} */
            kind: "directory" | "project";
            limits: components["schemas"]["WorkerLimits"];
            name: string;
            root_path: string;
            status: components["schemas"]["TargetStatus"];
            version: number;
        };
        AuditChange: {
            after?: components["schemas"]["ConfigurationValue"];
            after_override: boolean;
            before?: components["schemas"]["ConfigurationValue"];
            before_override: boolean;
            field: string;
            redacted: boolean;
        };
        Build: {
            arch: string;
            commit: string;
            go: string;
            os: string;
            version: string;
        };
        CertificateRenewal: {
            csr_pem: string;
        };
        ComponentStatus: {
            id: string;
            /** @enum {string} */
            status: "available" | "not_configured" | "not_implemented" | "unavailable";
        };
        /** @enum {string} */
        Confidence: "low" | "medium" | "high";
        ConfigurationAuditDetails: {
            changes: components["schemas"]["AuditChange"][];
            previous_revision: number;
            revision: number;
            scope: components["schemas"]["ConfigurationScope"];
        };
        ConfigurationAuditEvent: {
            /** @constant */
            action: "configuration.changed";
            actor_id: components["schemas"]["Id"];
            correlation_id: components["schemas"]["Id"];
            created_at: components["schemas"]["DateTime"];
            details: components["schemas"]["ConfigurationAuditDetails"];
            id: components["schemas"]["Id"];
            object_id?: components["schemas"]["Id"];
            /** @constant */
            outcome: "success";
        };
        ConfigurationAuditPage: {
            items: components["schemas"]["ConfigurationAuditEvent"][];
            next_cursor?: string;
        };
        ConfigurationField: {
            default: components["schemas"]["ConfigurationValue"];
            /** @enum {string} */
            kind: "integer" | "timezone" | "relative_paths" | "percent_pair" | "backup_path" | "boolean";
            max?: number;
            min?: number;
            name: string;
            /** @enum {string} */
            runtime: "applied" | "partial" | "pending";
            scopes: components["schemas"]["ConfigurationScope"][];
        };
        ConfigurationRevision: {
            /** @enum {string} */
            backup_state: "not_configured" | "pending_verification";
            effective: components["schemas"]["ConfigurationValues"];
            id?: components["schemas"]["Id"];
            inherited: components["schemas"]["ConfigurationValues"];
            overrides: components["schemas"]["ConfigurationValues"];
            revision: number;
            scope: components["schemas"]["ConfigurationScope"];
            version: components["schemas"]["Sha256"];
        };
        ConfigurationSave: {
            expected_version: components["schemas"]["Sha256"];
            overrides: components["schemas"]["ConfigurationValues"];
        };
        ConfigurationSchema: {
            fields: components["schemas"]["ConfigurationField"][];
            fixed: components["schemas"]["ConfigurationValues"];
        };
        /** @enum {string} */
        ConfigurationScope: "global" | "agent" | "target";
        ConfigurationValue: number | string | boolean | null | (number | string)[];
        ConfigurationValues: {
            [key: string]: components["schemas"]["ConfigurationValue"];
        };
        /** Format: date-time */
        DateTime: string;
        Enrollment: {
            csr_pem: string;
            name: string;
            token: string;
            version: string;
        };
        EnrollmentToken: {
            expires_at: components["schemas"]["DateTime"];
            token: components["schemas"]["Token"];
        };
        EnrollmentTokenCreate: {
            /** @default 900 */
            expires_in_seconds: number;
        };
        Error: {
            code: string;
            correlation_id: components["schemas"]["Id"];
            message: string;
            retryable: boolean;
        };
        EventAck: {
            event_ids: components["schemas"]["Id"][];
            stale_event_ids?: components["schemas"]["Id"][];
        };
        EventBatch: {
            events: components["schemas"]["AgentEvent"][];
            /** @constant */
            schema_version: 1;
        };
        ExpiringToken: {
            expires_at: components["schemas"]["DateTime"];
            token: components["schemas"]["Token"];
        };
        Finding: {
            /** @enum {string} */
            category: "malware" | "backdoor" | "secret" | "vulnerability" | "configuration" | "suspicious";
            confidence: components["schemas"]["Confidence"];
            created_at: components["schemas"]["DateTime"];
            id: components["schemas"]["Id"];
            severity: components["schemas"]["Severity"];
            status: components["schemas"]["FindingStatus"];
            target_id: components["schemas"]["Id"];
            version: components["schemas"]["Version"];
        };
        FindingPage: {
            items: components["schemas"]["Finding"][];
            next_cursor?: string;
        };
        /** @enum {string} */
        FindingStatus: "new" | "reviewed" | "ignored" | "contained" | "not_observed";
        GitAgentAllowlist: {
            agent_id: components["schemas"]["Id"];
            hosts: string[];
        };
        GitAgentAllowlistUpdate: {
            hosts: string[];
        };
        GitCredential: {
            created_at: components["schemas"]["DateTime"];
            fingerprint: string;
            id: components["schemas"]["Id"];
            kind: components["schemas"]["GitCredentialKind"];
            last4: string;
            name: string;
            revoked_at?: components["schemas"]["DateTime"];
            rotated_at?: components["schemas"]["DateTime"];
            username: string;
        };
        GitCredentialCreate: {
            kind: components["schemas"]["GitCredentialKind"];
            name: string;
            secret: string;
            username?: string;
        };
        /** @enum {string} */
        GitCredentialKind: "token" | "ssh_key";
        GitCredentialList: {
            items: components["schemas"]["GitCredential"][];
        };
        GitCredentialRotate: {
            secret: string;
        };
        GitFinding: {
            category: string;
            /** @enum {string} */
            confidence: "low" | "medium" | "high";
            details?: components["schemas"]["GitFindingDetails"];
            first_commit_sha?: string;
            first_seen_at: components["schemas"]["DateTime"];
            id: components["schemas"]["Id"];
            last_commit_sha?: string;
            last_seen_at: components["schemas"]["DateTime"];
            occurrences: number;
            path: string;
            plan?: components["schemas"]["GitPlan"];
            repository_id: components["schemas"]["Id"];
            repository_name: string;
            rule_id: string;
            rule_version: string;
            /** @enum {string} */
            severity: "info" | "low" | "medium" | "high" | "critical";
            /** @enum {string} */
            status: "new" | "reviewed" | "ignored";
            version: number;
        };
        GitFindingDetails: {
            advisory_id?: string;
            aliases?: string[];
            ecosystem?: string;
            fixed_version?: string;
            location?: string;
            package_name?: string;
            summary?: string;
            version?: string;
        };
        GitFindingList: {
            items: components["schemas"]["GitFinding"][];
            limit: number;
            offset: number;
            owners: components["schemas"]["GitFindingOwner"][];
            total: number;
        };
        GitFindingOccurrence: {
            commit_sha?: string;
            id: components["schemas"]["Id"];
            line: number;
            occurred_at: components["schemas"]["DateTime"];
            path: string;
            scan_id: components["schemas"]["Id"];
            scan_ref: string;
            scan_status: components["schemas"]["GitScanStatus"];
        };
        GitFindingOccurrenceList: {
            items: components["schemas"]["GitFindingOccurrence"][];
            limit: number;
            offset: number;
            total: number;
        };
        GitFindingOwner: {
            id: components["schemas"]["Id"];
            login: string;
        };
        GitFindingStatusUpdate: {
            /** @enum {string} */
            status: "new" | "reviewed" | "ignored";
            version: number;
        };
        GitGrant: {
            /** @enum {string} */
            capability: "" | "read" | "triage";
            login: string;
            role: string;
            user_id: components["schemas"]["Id"];
        };
        GitGrantInput: {
            /** @enum {string} */
            capability: "" | "read" | "triage";
            user_id: components["schemas"]["Id"];
        };
        GitGrantList: {
            items: components["schemas"]["GitGrant"][];
        };
        GitKnownHosts: {
            agent_id: components["schemas"]["Id"];
            known_hosts: string;
        };
        GitKnownHostsUpdate: {
            known_hosts: string;
        };
        GitPlan: {
            due_at?: components["schemas"]["DateTime"];
            finding_id: components["schemas"]["Id"];
            owner?: string;
            owner_id?: string;
            reason?: string;
            risk_expires_at?: components["schemas"]["DateTime"];
            status: string;
            updated_at: components["schemas"]["DateTime"];
            verified_at?: components["schemas"]["DateTime"];
            version: number;
        };
        GitPlanInput: {
            due_at?: components["schemas"]["DateTime"];
            owner_id?: string;
            reason?: string;
            risk_expires_at?: components["schemas"]["DateTime"];
            /** @enum {string} */
            status: "needs_review" | "planned" | "mitigated" | "risk_accepted" | "awaiting_verification" | "verified_fixed";
            version: number;
        };
        GitPlanNotice: {
            created_at: components["schemas"]["DateTime"];
            finding_id: components["schemas"]["Id"];
            id: components["schemas"]["Id"];
            kind: string;
            read_at?: components["schemas"]["DateTime"];
        };
        GitPlanNoticeList: {
            items: components["schemas"]["GitPlanNotice"][];
        };
        GitPRReport: {
            attempts: number;
            created_at: components["schemas"]["DateTime"];
            last_error?: string;
            pull_request_number: number;
            ref: string;
            resolved_commit?: string;
            scan_id: components["schemas"]["Id"];
            /** @enum {string} */
            status: "pending" | "processing" | "sent" | "failed";
            updated_at: components["schemas"]["DateTime"];
        };
        GitPRReportList: {
            items: components["schemas"]["GitPRReport"][];
        };
        GitRepository: {
            agent_id: components["schemas"]["Id"];
            created_at: components["schemas"]["DateTime"];
            credential_id: string;
            default_branch: string;
            disabled_at?: components["schemas"]["DateTime"];
            history_commit_limit: number;
            id: components["schemas"]["Id"];
            name: string;
            /** @enum {string} */
            pr_provider: "auto" | "github" | "gitlab" | "bitbucket_cloud" | "bitbucket_server";
            scan_interval_minutes: number;
            scan_retention_days: number;
            updated_at: components["schemas"]["DateTime"];
            url: string;
            webhook_enabled: boolean;
        };
        GitRepositoryCreate: {
            agent_id: components["schemas"]["Id"];
            credential_id?: components["schemas"]["Id"] | "";
            default_branch?: string;
            history_commit_limit?: number;
            name: string;
            /** @enum {string} */
            pr_provider?: "auto" | "github" | "gitlab" | "bitbucket_cloud" | "bitbucket_server";
            scan_interval_minutes?: number;
            scan_retention_days?: number;
            url: string;
        };
        GitRepositoryList: {
            items: components["schemas"]["GitRepository"][];
        };
        GitRepositoryUpdate: {
            credential_id?: string;
            default_branch: string;
            history_commit_limit?: number;
            name: string;
            /** @enum {string} */
            pr_provider?: "auto" | "github" | "gitlab" | "bitbucket_cloud" | "bitbucket_server";
            scan_interval_minutes?: number;
            scan_retention_days?: number;
            url: string;
        };
        GitScan: {
            base_ref?: string;
            base_sha?: string;
            /** @enum {string} */
            coverage?: "" | "complete" | "partial" | "failed";
            created_at: components["schemas"]["DateTime"];
            error_code?: string;
            files_processed: number;
            findings_count: number;
            finished_at?: components["schemas"]["DateTime"];
            head_sha?: string;
            id: components["schemas"]["Id"];
            include_history: boolean;
            pull_request_number?: number;
            ref: string;
            repository_id: components["schemas"]["Id"];
            resolved_commit?: string;
            started_at?: components["schemas"]["DateTime"];
            status: components["schemas"]["GitScanStatus"];
        };
        GitScanComponent: {
            dependency_kind: string;
            ecosystem: string;
            /** @enum {string} */
            evidence_source: "declared" | "installed";
            location: string;
            package_name: string;
            version: string;
        };
        GitScanCreate: {
            include_history?: boolean;
            ref?: string;
        };
        GitScanDetail: components["schemas"]["GitScan"] & {
            components: components["schemas"]["GitScanComponent"][];
            findings: components["schemas"]["GitScanFinding"][];
            limit: number;
            offset: number;
            total_findings: number;
            vulnerabilities: components["schemas"]["GitScanVulnerability"][];
        };
        GitScanFinding: {
            blob_sha256: string;
            category: string;
            commit_sha?: string;
            /** @enum {string} */
            confidence: "low" | "medium" | "high";
            line: number;
            path: string;
            rule_id: string;
            rule_version: string;
            /** @enum {string} */
            severity: "info" | "low" | "medium" | "high" | "critical";
        };
        GitScanLease: {
            allow_private: boolean;
            attempt: number;
            /** @enum {string} */
            credential_kind?: "" | "token" | "ssh_key";
            deadline: components["schemas"]["DateTime"];
            default_branch: string;
            history_limit: number;
            include_history: boolean;
            known_hosts?: string;
            lease_expires_at: components["schemas"]["DateTime"];
            name: string;
            ref: string;
            repository_id: components["schemas"]["Id"];
            scan_id: components["schemas"]["Id"];
            secret?: string;
            token: string;
            url: string;
            username?: string;
        };
        GitScanList: {
            items: components["schemas"]["GitScan"][];
            limit: number;
            offset: number;
            total: number;
        };
        GitScanReport: {
            attempt: number;
            /** @enum {string} */
            coverage?: "" | "complete" | "partial" | "failed";
            error_code?: string;
            files_processed: number;
            findings: components["schemas"]["GitScanFinding"][];
            resolved_commit: string;
            status: components["schemas"]["GitScanStatus"];
            token: string;
        };
        /** @enum {string} */
        GitScanStatus: "queued" | "running" | "completed" | "partial" | "failed" | "canceled";
        GitScanSummary: {
            cache_bytes: number;
            cache_entries: number;
            cache_stale_entries: number;
            canceled: number;
            completed: number;
            failed: number;
            failed_last_24h: number;
            findings: number;
            partial: number;
            queued: number;
            running: number;
        };
        GitScanVulnerability: {
            advisory_id: string;
            aliases: string[];
            /** @enum {string} */
            applicability: "affected" | "unknown";
            /** @enum {string} */
            confidence: "low" | "medium" | "high";
            dependency_kind: string;
            ecosystem: string;
            fixed_version?: string;
            location: string;
            package_name: string;
            package_version: string;
            /** @enum {string} */
            severity: "info" | "low" | "medium" | "high" | "critical";
            summary: string;
        };
        GitWebhookConfig: {
            enabled: boolean;
            path?: string;
            repository_id: components["schemas"]["Id"];
            secret?: string;
        };
        GitWebhookDelivery: {
            delivery_id: string;
            event: string;
            outcome: string;
            received_at: components["schemas"]["DateTime"];
            ref: string;
            scan_id?: components["schemas"]["Id"];
        };
        GitWebhookDeliveryList: {
            items: components["schemas"]["GitWebhookDelivery"][];
        };
        GitWebhookResult: {
            duplicate: boolean;
            ignored: boolean;
            queued: boolean;
            ref?: string;
            replay: boolean;
            scan_id?: components["schemas"]["Id"];
        };
        Heartbeat: {
            capabilities?: string[];
            /** @enum {string} */
            health: "online" | "degraded";
            metrics?: components["schemas"]["AgentMetrics"];
            policy_revision?: components["schemas"]["Version"];
            sequence: number;
            version: string;
        };
        HeartbeatAck: {
            entitlement?: components["schemas"]["AgentEntitlement"];
            file_worker_concurrency?: number;
            full_scan_concurrency?: number;
            heartbeat_seconds?: number;
            server_time: components["schemas"]["DateTime"];
            spool_quota_mib?: number;
        };
        /** Format: uuid */
        Id: string;
        InventoryComponent: {
            /** @enum {string} */
            dependency_kind: "direct" | "transitive" | "unknown" | "runtime";
            /** @enum {string} */
            ecosystem: "Packagist" | "Go" | "npm" | "PyPI" | "php" | "node" | "python";
            evidence_location: string;
            /** @enum {string} */
            evidence_source: "declared" | "installed" | "running" | "host_runtime";
            package_name: string;
            version: string;
        };
        InventoryPage: {
            component_count: number;
            /** @enum {string} */
            coverage: "complete" | "partial" | "failed";
            id: components["schemas"]["Id"];
            issues: string[];
            items: components["schemas"]["InventoryComponent"][];
            next_offset?: number;
            observed_at: components["schemas"]["DateTime"];
            received_at: components["schemas"]["DateTime"];
            stale: boolean;
        };
        InventoryReport: {
            components: components["schemas"]["InventoryComponent"][];
            /** @enum {string} */
            coverage: "complete" | "partial" | "failed";
            id: components["schemas"]["Id"];
            issues: string[];
            observed_at: components["schemas"]["DateTime"];
            target_version: number;
        };
        IssuedCertificate: {
            agent_id: components["schemas"]["Id"];
            ca_pem: string;
            certificate_pem: string;
            entitlement?: components["schemas"]["AgentEntitlement"];
            expires_at: components["schemas"]["DateTime"];
        };
        Job: {
            cancel_requested: boolean;
            created_at: components["schemas"]["DateTime"];
            error_code?: string;
            files_processed: number;
            id: components["schemas"]["Id"];
            /** @enum {string} */
            origin: "manual" | "scheduled" | "filesystem" | "reconciliation" | "upload" | "verification" | "offline_schedule";
            profile: components["schemas"]["Profile"];
            status: components["schemas"]["JobStatus"];
            target_id: components["schemas"]["Id"];
        };
        JobClaim: {
            available_slots: number;
        };
        JobLease: {
            attempt: number;
            deadline: components["schemas"]["DateTime"];
            job_id: components["schemas"]["Id"];
            lease_expires_at: components["schemas"]["DateTime"];
            /** @description Lease token. Jangan simpan pada log. */
            lease_token: string;
            profile: components["schemas"]["Profile"];
            target_id: components["schemas"]["Id"];
        };
        JobPage: {
            items: components["schemas"]["Job"][];
            next_cursor?: string;
        };
        JobProgress: {
            attempt: number;
            /** @enum {string} */
            error_code?: "scanner_unavailable" | "scan_incomplete" | "temporary_unavailable" | "target_not_approved" | "target_scope_invalid" | "access_denied" | "sandbox_unavailable" | "disk_limit" | "worker_limit";
            files_processed?: number;
            /** @description Lease token. Jangan simpan pada log. */
            lease_token: string;
            /** @enum {string} */
            status: "running" | "completed" | "partial" | "failed" | "canceled";
        };
        JobProgressAck: {
            cancel_requested: boolean;
            lease_expires_at?: components["schemas"]["DateTime"];
        };
        JobResultEvent: {
            id: components["schemas"]["Id"];
            /** @constant */
            kind: "job_result";
            occurred_at: components["schemas"]["DateTime"];
            payload: components["schemas"]["JobResultPayload"];
            sequence: number;
            target_id: components["schemas"]["Id"];
        };
        JobResultPayload: {
            attempt: number;
            /** @enum {string} */
            error_code?: "scanner_unavailable" | "scan_incomplete" | "temporary_unavailable" | "target_not_approved" | "target_scope_invalid" | "access_denied" | "sandbox_unavailable" | "disk_limit" | "worker_limit";
            files_processed: number;
            job_id: components["schemas"]["Id"];
            /** @description Lease token. Jangan simpan pada log. */
            lease_token: string;
            /** @enum {string} */
            status: "completed" | "partial" | "failed" | "canceled";
        };
        /** @enum {string} */
        JobStatus: "queued" | "running" | "completed" | "partial" | "failed" | "canceled";
        License: {
            agent_count: number;
            can_enroll: boolean;
            claims?: components["schemas"]["LicenseClaims"];
            clock_anomaly: boolean;
            installation_public_key_hash: string;
            online_configured: boolean;
            over_limit: boolean;
            reminders: components["schemas"]["LicenseReminder"][];
            remote_failed: boolean;
            remote_success_at?: components["schemas"]["DateTime"];
            status: components["schemas"]["LicenseStatus"];
            trust_configured: boolean;
        };
        LicenseActivate: {
            code: string;
        };
        LicenseClaims: {
            customer_id: string;
            expires_at?: components["schemas"]["DateTime"];
            features: string[];
            installation_public_key_hash: string;
            issued_at: components["schemas"]["DateTime"];
            key_id: string;
            license_id: components["schemas"]["Id"];
            max_agents: number;
            /** @enum {string} */
            plan: "trial" | "subscription" | "perpetual";
            revision: number;
            updates_until: components["schemas"]["DateTime"];
            valid_from: components["schemas"]["DateTime"];
            /** @constant */
            version: 1;
        };
        LicenseReminder: {
            created_at: components["schemas"]["DateTime"];
            /** @enum {integer} */
            days: 30 | 7 | 1;
            id: components["schemas"]["Id"];
        };
        /** @enum {string} */
        LicenseStatus: "unlicensed" | "active" | "expired" | "revoked" | "invalid";
        Liveness: {
            /** @constant */
            status: "alive";
        };
        Login: {
            login: string;
            password: string;
        };
        LoginChallenge: {
            challenge_token: components["schemas"]["Token"];
            expires_at: components["schemas"]["DateTime"];
        };
        Mfa: {
            challenge_token: components["schemas"]["Token"];
            code: string;
            /** @enum {string} */
            method: "totp" | "recovery_code";
        };
        NotificationChannel: {
            created_at: components["schemas"]["DateTime"];
            enabled: boolean;
            events: ("finding" | "quarantine" | "agent" | "vulnerability" | "remediation" | "license")[];
            id: components["schemas"]["Id"];
            include_paths: boolean;
            /** @enum {string} */
            kind: "webhook" | "email";
            /** @enum {string} */
            min_severity: "medium" | "high" | "critical";
            name: string;
            settings: components["schemas"]["NotificationSettings"];
            updated_at: components["schemas"]["DateTime"];
            version: number;
        };
        NotificationChannelInput: {
            enabled: boolean;
            events: ("finding" | "quarantine" | "agent" | "vulnerability" | "remediation" | "license")[];
            expected_version?: number;
            include_paths: boolean;
            /** @enum {string} */
            kind: "webhook" | "email";
            /** @enum {string} */
            min_severity: "medium" | "high" | "critical";
            name: string;
            password?: string;
            settings: components["schemas"]["NotificationSettings"];
        };
        NotificationChannelList: {
            deliveries: components["schemas"]["NotificationDelivery"][];
            items: components["schemas"]["NotificationChannel"][];
        };
        NotificationChannelResult: {
            channel: components["schemas"]["NotificationChannel"];
            /** @description Kunci HMAC webhook baru; kosong untuk email. */
            secret?: string;
        };
        NotificationDelivery: {
            attempts: number;
            channel_id: components["schemas"]["Id"];
            created_at: components["schemas"]["DateTime"];
            event: string;
            id: components["schemas"]["Id"];
            last_error?: string;
            next_attempt_at: components["schemas"]["DateTime"];
            sent_at?: components["schemas"]["DateTime"];
            /** @enum {string} */
            severity: "medium" | "high" | "critical";
            /** @enum {string} */
            status: "pending" | "sent" | "failed";
        };
        /** @description Webhook memakai url. Email memakai host, port, security, username, from, dan to. */
        NotificationSettings: {
            /** Format: email */
            from?: string;
            host?: string;
            /** Format: uri */
            link_base?: string;
            port?: number;
            /** @enum {string} */
            security?: "starttls" | "tls";
            to?: string[];
            /** Format: uri */
            url?: string;
            username?: string;
        };
        NotificationTestResult: {
            code?: string;
            /** @enum {string} */
            result: "sent" | "failed";
        };
        NotificationVersion: {
            expected_version: number;
        };
        ObservationBatch: {
            items: components["schemas"]["ReportedObservation"][];
        };
        ObservationFinding: {
            archive_entry?: number;
            /** @enum {string} */
            category: "malware" | "backdoor" | "secret" | "obfuscation" | "diagnostic";
            /** @enum {string} */
            confidence: "low" | "medium" | "high";
            line?: number;
            rule_id: string;
            rule_version: string;
            /** @enum {string} */
            severity: "low" | "medium" | "high" | "critical";
        };
        /** @enum {string} */
        Profile: "quick" | "full";
        QuarantineAction: {
            /** @enum {string} */
            action: "restore" | "restore_with_whitelist" | "delete";
            expected_item_version: number;
            /** @description Maksimum 512 byte UTF-8. */
            reason: string;
            whitelist_expires_at?: components["schemas"]["DateTime"];
        };
        QuarantineActionAck: {
            /** @enum {string} */
            action: "restore" | "restore_with_whitelist" | "delete";
            id: components["schemas"]["Id"];
            result_reason?: string;
            /** @enum {string} */
            status: "pending" | "running" | "succeeded" | "failed" | "partial";
        };
        QuarantineAllowance: {
            allowed: boolean;
        };
        QuarantineCommand: {
            /** @enum {string} */
            action: "restore" | "restore_with_whitelist" | "delete";
            actor_id: components["schemas"]["Id"];
            id: components["schemas"]["Id"];
            lease_id: components["schemas"]["Id"];
            object_id: components["schemas"]["Id"];
            /** @description Maksimum 512 byte UTF-8. */
            reason: string;
            sha256: components["schemas"]["Sha256"];
            target_id: components["schemas"]["Id"];
        };
        QuarantineInventory: {
            object_id: components["schemas"]["Id"];
            relative_path: string;
            sha256: components["schemas"]["Sha256"];
            /** Format: int64 */
            size_bytes: number;
            target_id: components["schemas"]["Id"];
        };
        QuarantineItem: {
            created_at: components["schemas"]["DateTime"];
            id: components["schemas"]["Id"];
            latest_action?: components["schemas"]["QuarantineActionAck"];
            relative_path: string;
            sha256: components["schemas"]["Sha256"];
            /** Format: int64 */
            size_bytes: number;
            /** @enum {string} */
            status: "quarantined" | "restored" | "deleted" | "partial";
            target_id: components["schemas"]["Id"];
            target_name: string;
            version: number;
        };
        QuarantinePage: {
            items: components["schemas"]["QuarantineItem"][];
            next_cursor?: components["schemas"]["Id"];
        };
        QuarantineReceipt: {
            lease_id: components["schemas"]["Id"];
            reason?: string;
            /** @enum {string} */
            status: "restored" | "deleted" | "failed" | "partial";
        };
        Readiness: {
            dependencies: {
                /** @enum {string} */
                database: "available" | "not_configured" | "unavailable";
                /** @enum {string} */
                queue: "not_implemented" | "unavailable";
            };
            /** @constant */
            reason: "dependencies_unavailable";
            /** @constant */
            status: "not_ready";
        };
        Ready: {
            dependencies: {
                /** @constant */
                database: "available";
                /** @constant */
                queue: "available";
            };
            /** @constant */
            status: "ready";
        };
        RemediationNotice: {
            created_at: components["schemas"]["DateTime"];
            finding_id: components["schemas"]["Id"];
            id: components["schemas"]["Id"];
            kind: string;
            read_at?: components["schemas"]["DateTime"];
        };
        RemediationOwner: {
            id: components["schemas"]["Id"];
            login: string;
        };
        RemediationPlan: {
            advisory_id: string;
            /** @enum {string} */
            applicability?: "affected" | "unknown";
            due_at?: components["schemas"]["DateTime"];
            ecosystem: string;
            finding_id: components["schemas"]["Id"];
            id: components["schemas"]["Id"];
            owner?: string;
            owner_id?: components["schemas"]["Id"];
            package_name: string;
            reason?: string;
            risk_expires_at?: components["schemas"]["DateTime"];
            status: components["schemas"]["RemediationStatus"];
            updated_at: components["schemas"]["DateTime"];
            verification_requested_at?: components["schemas"]["DateTime"];
            verified_at?: components["schemas"]["DateTime"];
            verified_snapshot_id?: components["schemas"]["Id"];
            version: components["schemas"]["Version"];
        };
        RemediationPlanCreate: {
            due_at?: components["schemas"]["DateTime"];
            finding_id: components["schemas"]["Id"];
            owner_id?: components["schemas"]["Id"];
            reason?: string;
            risk_expires_at?: components["schemas"]["DateTime"];
            /** @enum {string} */
            status: "needs_review" | "planned" | "mitigated" | "risk_accepted" | "awaiting_verification";
        };
        RemediationPlanUpdate: {
            due_at?: components["schemas"]["DateTime"];
            owner_id?: components["schemas"]["Id"];
            reason?: string;
            risk_expires_at?: components["schemas"]["DateTime"];
            /** @enum {string} */
            status: "needs_review" | "planned" | "mitigated" | "risk_accepted" | "awaiting_verification";
            version: components["schemas"]["Version"];
        };
        /** @enum {string} */
        RemediationStatus: "needs_review" | "planned" | "mitigated" | "risk_accepted" | "awaiting_verification" | "verified_fixed";
        RemediationWorkspace: {
            can_edit: boolean;
            finding?: components["schemas"]["VulnerabilityGroup"];
            items: components["schemas"]["RemediationPlan"][];
            next_cursor?: components["schemas"]["Id"];
            notices: components["schemas"]["RemediationNotice"][];
            owners: components["schemas"]["RemediationOwner"][];
            selected_plan?: components["schemas"]["RemediationPlan"];
        };
        ReportedObservation: {
            /** @enum {string} */
            coverage: "complete" | "partial" | "skipped" | "failed" | "missing";
            findings: components["schemas"]["ObservationFinding"][];
            observed_at: components["schemas"]["DateTime"];
            reason?: string;
            relative_path: string;
        };
        RuntimeSupport: {
            ecosystem: string;
            evidence_location: string;
            /** @enum {string} */
            evidence_source: "declared" | "installed" | "running" | "host_runtime";
            /** Format: uri */
            reference?: string;
            /** @enum {string} */
            status: "supported" | "end_of_life" | "unknown";
            support_until?: string;
            version: string;
        };
        ScanCreate: {
            profile: components["schemas"]["Profile"];
            target_id: components["schemas"]["Id"];
        };
        ScanObservation: {
            /** @enum {string} */
            coverage: "complete" | "partial" | "skipped" | "failed" | "missing";
            findings: components["schemas"]["ObservationFinding"][];
            findings_at?: components["schemas"]["DateTime"];
            id: components["schemas"]["Id"];
            observed_at: components["schemas"]["DateTime"];
            reason?: string;
            relative_path: string;
            target_id: components["schemas"]["Id"];
            target_name: string;
        };
        ScanObservationPage: {
            items: components["schemas"]["ScanObservation"][];
            next_cursor?: components["schemas"]["Id"];
        };
        ScheduledResultEvent: {
            id: components["schemas"]["Id"];
            /** @constant */
            kind: "scheduled_result";
            occurred_at: components["schemas"]["DateTime"];
            payload: components["schemas"]["ScheduledResultPayload"];
            sequence: number;
            target_id: components["schemas"]["Id"];
        };
        ScheduledResultPayload: {
            /** @enum {string} */
            error_code?: "scanner_unavailable" | "scan_incomplete" | "temporary_unavailable" | "target_not_approved" | "target_scope_invalid" | "access_denied" | "sandbox_unavailable" | "disk_limit" | "worker_limit";
            files_processed: number;
            profile: components["schemas"]["Profile"];
            schedule_id: components["schemas"]["Id"];
            scheduled_at: components["schemas"]["DateTime"];
            /** @enum {string} */
            status: "completed" | "partial" | "failed" | "canceled";
        };
        /** @enum {string} */
        Scope: "read" | "scan" | "triage" | "restore" | "whitelist" | "delete_quarantine" | "download_quarantine";
        Session: {
            csrf_token: components["schemas"]["Token"];
            expires_at: components["schemas"]["DateTime"];
            /** @enum {string} */
            role: "admin" | "operator" | "viewer";
            user_id: components["schemas"]["Id"];
        };
        SetupFinish: {
            code: string;
            login: string;
            password: string;
            token: components["schemas"]["Token"];
        };
        SetupRecovery: {
            recovery_codes: string[];
        };
        SetupSecret: {
            totp_secret: string;
        };
        SetupStart: {
            token: components["schemas"]["Token"];
        };
        /** @enum {string} */
        Severity: "info" | "low" | "medium" | "high" | "critical";
        Sha256: string;
        SystemStatus: {
            build: components["schemas"]["Build"];
            checked_at: components["schemas"]["DateTime"];
            components: components["schemas"]["ComponentStatus"][];
            /** @enum {string} */
            protection: "not_active" | "per_target";
            /** @enum {string} */
            stage: "foundation" | "authenticated";
        };
        Target: {
            /** @description Ditampilkan kepada admin. */
            agent_id?: components["schemas"]["Id"];
            id: components["schemas"]["Id"];
            /** @enum {string} */
            kind: "directory" | "project" | "dashboard_upload";
            name: string;
            /** @description Ditampilkan kepada admin. */
            root_path?: string;
            status: components["schemas"]["TargetStatus"];
            /** Format: date-time */
            validated_at?: string;
            validation_reason?: components["schemas"]["TargetValidationReason"];
            version: components["schemas"]["Version"];
        };
        TargetCreate: {
            agent_id: components["schemas"]["Id"];
            /** @enum {string} */
            kind: "directory" | "project";
            name: string;
            root_path: string;
        };
        TargetGrants: {
            capabilities: components["schemas"]["Scope"][];
        };
        TargetPage: {
            items: components["schemas"]["Target"][];
            next_cursor?: components["schemas"]["Id"];
        };
        /** @enum {string} */
        TargetStatus: "pending" | "active" | "disabled";
        /** @description Persetujuan wajib tanpa reason. Penolakan wajib menggunakan kode reason yang terdaftar. */
        TargetValidation: {
            accepted: boolean;
            reason?: components["schemas"]["TargetValidationReason"];
            version: number;
        };
        /** @enum {string} */
        TargetValidationReason: "path_unavailable" | "access_denied" | "sandbox_unavailable" | "disk_limit" | "worker_limit";
        /** @description Nilai rahasia untuk operasi terkait. Jangan sertakan dalam log atau rekaman replay umum. */
        Token: string;
        UpdateGitGrantsRequest: {
            items: components["schemas"]["GitGrantInput"][];
        };
        UpdateManifest: {
            channel: string;
            data_at?: components["schemas"]["DateTime"];
            key_id: string;
            /** @enum {string} */
            kind: "rules" | "signatures" | "advisory" | "software";
            minimum_engine_version: string;
            payload_bytes: number;
            provenance: string;
            released_at: components["schemas"]["DateTime"];
            /** @constant */
            schema_version: 1;
            serial: number;
            sha256: string;
            version: string;
        };
        UpdatePackage: {
            active: boolean;
            id: components["schemas"]["Id"];
            imported_at: components["schemas"]["DateTime"];
            manifest: components["schemas"]["UpdateManifest"];
        };
        UpdatePackageImport: {
            /** Format: binary */
            package: string;
        };
        UpdateRollback: {
            channel: string;
            expected_active_id: components["schemas"]["Id"] | "";
            /** @enum {string} */
            kind: "rules" | "signatures" | "software";
            target_id?: components["schemas"]["Id"];
        };
        Upload: {
            /** Format: binary */
            file: string;
        };
        UploadAnalysis: {
            files_analyzed: number;
            files_skipped: number;
            findings: components["schemas"]["UploadFinding"][];
            findings_truncated?: boolean;
            reasons?: string[];
            rule_set_version: string;
            /** @enum {unknown} */
            status: "analyzed" | "partial" | "unsupported";
        };
        UploadEvidence: {
            archive_entry?: number;
            code: string;
            line?: number;
            redacted?: boolean;
        };
        UploadFinding: {
            action: string;
            category: string;
            confidence: string;
            evidence: components["schemas"]["UploadEvidence"];
            rule_id: string;
            /** @description Versi katalog untuk temuan signature hash; kosong untuk temuan paket aturan. */
            rule_version?: string;
            severity: string;
        };
        UploadImageAdvisories: {
            catalog?: {
                /** @enum {unknown} */
                ecosystem: "Packagist" | "PyPI" | "npm" | "Ubuntu:26.04:LTS";
                /** @enum {unknown} */
                status: "available" | "stale" | "unavailable";
            }[];
            /** Format: date-time */
            checked_at?: string;
            /** @description Ordered as in image_archive.images */
            images?: components["schemas"]["UploadImageAdvisoryCheck"][];
            /** @enum {unknown} */
            status: "complete" | "partial" | "unavailable";
        };
        UploadImageAdvisoryCheck: {
            match_count: number;
            matches: {
                advisory_id: string;
                /** @enum {unknown} */
                applicability: "affected" | "unknown";
                /** @enum {unknown} */
                ecosystem: "Packagist" | "PyPI" | "npm" | "Ubuntu:26.04:LTS";
                fixed_version?: string;
                package_name: string;
                related_cve_count?: number;
                related_cves?: string[];
                /** @enum {unknown} */
                severity: "critical" | "high" | "medium" | "low" | "info";
                version_count: number;
                versions: string[];
            }[];
            /** @enum {unknown} */
            status: "complete" | "partial";
        };
        UploadImageArchive: {
            /** @enum {unknown} */
            format: "docker_save" | "oci_layout";
            images: {
                architecture: string;
                config_digest: string;
                inventory?: components["schemas"]["UploadImageInventory"];
                layer_count: number;
                manifest_digest?: string;
                os: string;
                reference?: string;
                variant?: string;
            }[];
        };
        UploadImageInventory: {
            /** @enum {unknown} */
            coverage: "complete" | "partial";
            issues: string[];
            packages: {
                architecture?: string;
                /** @enum {unknown} */
                ecosystem: "Packagist" | "PyPI" | "npm" | "Ubuntu:26.04:LTS";
                name: string;
                version: string;
            }[];
        };
        UploadInspection: {
            analysis?: components["schemas"]["UploadAnalysis"];
            archive_depth: number;
            archive_entries: number;
            archive_expanded_bytes: number;
            image_advisories?: components["schemas"]["UploadImageAdvisories"];
            image_archive?: components["schemas"]["UploadImageArchive"];
            media_type?: string;
            reason?: string;
            sha256?: string;
            size_bytes: number;
            /** @enum {unknown} */
            status: "inspected" | "partial" | "unsupported" | "failed";
        };
        UploadPage: {
            items: components["schemas"]["UploadRecord"][];
            max_file_bytes: number;
            next_cursor?: string;
            quota_bytes: number;
            /** @enum {string} */
            quota_warning: "ok" | "warning" | "critical";
            used_bytes: number;
        };
        UploadPreview: {
            text: string;
            truncated: boolean;
        };
        UploadRecord: {
            /** Format: date-time */
            created_at: string;
            error_code?: string;
            /** Format: date-time */
            expires_at: string;
            filename: string;
            id: components["schemas"]["Id"];
            result?: components["schemas"]["UploadInspection"];
            sha256: string;
            size_bytes: number;
            /** @enum {unknown} */
            status: "queued" | "running" | "completed" | "partial" | "failed" | "canceled";
            target_id: components["schemas"]["Id"];
        };
        Version: number;
        VulnerabilityCatalog: {
            /** @enum {string} */
            ecosystem: "Packagist" | "Go" | "PyPI" | "npm";
            /** @enum {string} */
            status: "available" | "stale" | "unavailable" | "unsupported";
        };
        VulnerabilityEvidence: {
            advisory_id: string;
            /** @enum {string} */
            applicability: "affected" | "unknown";
            evidence_location: string;
            /** @enum {string} */
            evidence_source: "declared" | "installed" | "running" | "host_runtime";
            reason: string;
            version: string;
        };
        VulnerabilityGroup: {
            advisory_id: string;
            aliases: string[];
            /** @enum {string} */
            applicability: "affected" | "unknown";
            confidence: components["schemas"]["Confidence"];
            cvss_base?: number;
            ecosystem: string;
            evidence: components["schemas"]["VulnerabilityEvidence"][];
            evidence_count: number;
            fixed_version?: string;
            id: components["schemas"]["Id"];
            package_name: string;
            severity: components["schemas"]["Severity"];
            summary: string;
        };
        VulnerabilityPage: {
            affected: number;
            catalog: components["schemas"]["VulnerabilityCatalog"][];
            check_id?: components["schemas"]["Id"];
            checked_at?: components["schemas"]["DateTime"];
            /** @enum {string} */
            inventory_coverage?: "complete" | "partial" | "failed";
            inventory_stale: boolean;
            items: components["schemas"]["VulnerabilityGroup"][];
            limited: boolean;
            next_offset?: number;
            runtimes: components["schemas"]["RuntimeSupport"][];
            snapshot_at?: components["schemas"]["DateTime"];
            snapshot_id?: components["schemas"]["Id"];
            /** @enum {string} */
            state: "waiting_inventory" | "pending" | "current";
            uncovered_packages: number;
            unknown: number;
        };
        WhitelistCreate: {
            expires_at?: components["schemas"]["DateTime"];
            /** @description Maksimum 512 byte UTF-8. */
            reason: string;
            sha256: components["schemas"]["Sha256"];
            target_id: components["schemas"]["Id"];
        };
        WhitelistEntry: {
            active: boolean;
            created_at: components["schemas"]["DateTime"];
            created_by: components["schemas"]["Id"];
            expires_at?: components["schemas"]["DateTime"];
            id: components["schemas"]["Id"];
            /** @description Maksimum 512 byte UTF-8. */
            reason: string;
            revoked_at?: components["schemas"]["DateTime"];
            sha256: components["schemas"]["Sha256"];
            target_id: components["schemas"]["Id"];
        };
        WhitelistPage: {
            items: components["schemas"]["WhitelistEntry"][];
            next_cursor?: components["schemas"]["Id"];
        };
        WorkerLimits: {
            archive_depth: number;
            archive_entries: number;
            auto_quarantine: boolean;
            cpu_percent: number;
            exclude_paths: string[];
            expanded_mib: number;
            file_mib: number;
            memory_mib: number;
            minimum_disk_gib: number;
            minimum_disk_percent: number;
            quarantine_gib: number;
            reconcile_hours: number;
            stability_seconds: number;
            timeout_seconds: number;
            whitelist_revision: string;
        };
    };
    responses: {
        /** @description Input gagal divalidasi. */
        Error400: {
            headers: {
                [name: string]: unknown;
            };
            content: {
                "application/json": components["schemas"]["Error"];
            };
        };
        /** @description Identitas atau bukti autentikasi tidak valid. */
        Error401: {
            headers: {
                [name: string]: unknown;
            };
            content: {
                "application/json": components["schemas"]["Error"];
            };
        };
        /** @description Izin tidak mencukupi. */
        Error403: {
            headers: {
                [name: string]: unknown;
            };
            content: {
                "application/json": components["schemas"]["Error"];
            };
        };
        /** @description Objek tidak tersedia pada cakupan pemanggil. */
        Error404: {
            headers: {
                [name: string]: unknown;
            };
            content: {
                "application/json": components["schemas"]["Error"];
            };
        };
        /** @description Metode HTTP tidak didukung. */
        Error405: {
            headers: {
                [name: string]: unknown;
            };
            content: {
                "application/json": components["schemas"]["Error"];
            };
        };
        /** @description Konflik versi, status, atau idempotensi. */
        Error409: {
            headers: {
                [name: string]: unknown;
            };
            content: {
                "application/json": components["schemas"]["Error"];
            };
        };
        /** @description Payload melebihi batas. */
        Error413: {
            headers: {
                [name: string]: unknown;
            };
            content: {
                "application/json": components["schemas"]["Error"];
            };
        };
        /** @description Format permintaan tidak didukung. */
        Error415: {
            headers: {
                [name: string]: unknown;
            };
            content: {
                "application/json": components["schemas"]["Error"];
            };
        };
        /** @description Paket atau bukti tanda tangan tidak dapat diverifikasi. */
        Error422: {
            headers: {
                [name: string]: unknown;
            };
            content: {
                "application/json": components["schemas"]["Error"];
            };
        };
        /** @description Protokol agent tidak kompatibel. */
        Error426: {
            headers: {
                [name: string]: unknown;
            };
            content: {
                "application/json": components["schemas"]["Error"];
            };
        };
        /** @description Batas permintaan tercapai. */
        Error429: {
            headers: {
                [name: string]: unknown;
            };
            content: {
                "application/json": components["schemas"]["Error"];
            };
        };
        /** @description Kesalahan internal. */
        Error500: {
            headers: {
                [name: string]: unknown;
            };
            content: {
                "application/json": components["schemas"]["Error"];
            };
        };
        /** @description Layanan terkait belum siap. */
        Error503: {
            headers: {
                [name: string]: unknown;
            };
            content: {
                "application/json": components["schemas"]["Error"];
            };
        };
    };
    parameters: {
        /** @description Wajib untuk agent dan target. Kosong untuk global. */
        configurationResource: components["schemas"]["Id"];
        configurationScope: components["schemas"]["ConfigurationScope"];
        cursor: string;
        id: components["schemas"]["Id"];
        key: string;
        limit: number;
        severity: components["schemas"]["Severity"];
        status: components["schemas"]["FindingStatus"];
        target: components["schemas"]["Id"];
        targetId: components["schemas"]["Id"];
    };
    requestBodies: never;
    headers: never;
    pathItems: never;
}
export type $defs = Record<string, never>;
export interface operations {
    renewAgentCertificate: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["CertificateRenewal"];
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["IssuedCertificate"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            405: components["responses"]["Error405"];
            413: components["responses"]["Error413"];
            415: components["responses"]["Error415"];
            429: components["responses"]["Error429"];
            503: components["responses"]["Error503"];
        };
    };
    submitAgentEvents: {
        parameters: {
            query?: never;
            header?: {
                /** @description Versi operasi agent. Header yang tidak dikirim memakai kontrak v1. */
                "X-HeemalScan-Protocol"?: string;
            };
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["EventBatch"];
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["EventAck"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            405: components["responses"]["Error405"];
            409: components["responses"]["Error409"];
            413: components["responses"]["Error413"];
            415: components["responses"]["Error415"];
            426: components["responses"]["Error426"];
            503: components["responses"]["Error503"];
        };
    };
    reportGitScan: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["id"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["GitScanReport"];
            };
        };
        responses: {
            /** @description Hasil scan Git diterima. */
            204: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            409: components["responses"]["Error409"];
            503: components["responses"]["Error503"];
        };
    };
    claimGitScan: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["GitScanLease"];
                };
            };
            /** @description Tidak ada scan Git yang menunggu. */
            204: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            503: components["responses"]["Error503"];
        };
    };
    sendHeartbeat: {
        parameters: {
            query?: never;
            header?: {
                /** @description Versi operasi agent. Header yang tidak dikirim memakai kontrak v1. */
                "X-HeemalScan-Protocol"?: string;
            };
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["Heartbeat"];
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["HeartbeatAck"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            405: components["responses"]["Error405"];
            409: components["responses"]["Error409"];
            413: components["responses"]["Error413"];
            415: components["responses"]["Error415"];
            426: components["responses"]["Error426"];
            429: components["responses"]["Error429"];
            503: components["responses"]["Error503"];
        };
    };
    reportJobProgress: {
        parameters: {
            query?: never;
            header?: {
                /** @description Versi operasi agent. Header yang tidak dikirim memakai kontrak v1. */
                "X-HeemalScan-Protocol"?: string;
            };
            path: {
                id: components["parameters"]["id"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["JobProgress"];
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["JobProgressAck"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            405: components["responses"]["Error405"];
            409: components["responses"]["Error409"];
            413: components["responses"]["Error413"];
            415: components["responses"]["Error415"];
            426: components["responses"]["Error426"];
            503: components["responses"]["Error503"];
        };
    };
    claimJob: {
        parameters: {
            query?: never;
            header?: {
                /** @description Versi operasi agent. Header yang tidak dikirim memakai kontrak v1. */
                "X-HeemalScan-Protocol"?: string;
            };
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["JobClaim"];
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["JobLease"];
                };
            };
            /** @description Tidak ada pekerjaan yang tersedia. */
            204: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            405: components["responses"]["Error405"];
            409: components["responses"]["Error409"];
            413: components["responses"]["Error413"];
            415: components["responses"]["Error415"];
            426: components["responses"]["Error426"];
            503: components["responses"]["Error503"];
        };
    };
    getAgentPolicy: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["AgentPolicy"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            429: components["responses"]["Error429"];
            500: components["responses"]["Error500"];
        };
    };
    getAgentProtocol: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Versi protokol pusat. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": {
                        /** @constant */
                        protocol_version: "1";
                    };
                };
            };
            401: components["responses"]["Error401"];
        };
    };
    reportQuarantineResult: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["id"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["QuarantineReceipt"];
            };
        };
        responses: {
            /** @description Tidak ada konten. */
            204: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            404: components["responses"]["Error404"];
            409: components["responses"]["Error409"];
            503: components["responses"]["Error503"];
        };
    };
    claimQuarantineAction: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["QuarantineCommand"];
                };
            };
            /** @description Tidak ada konten. */
            204: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            401: components["responses"]["Error401"];
            503: components["responses"]["Error503"];
        };
    };
    reportQuarantineItem: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["QuarantineInventory"];
            };
        };
        responses: {
            /** @description Tidak ada konten. */
            204: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            404: components["responses"]["Error404"];
            409: components["responses"]["Error409"];
            503: components["responses"]["Error503"];
        };
    };
    downloadSignedRules: {
        parameters: {
            query?: never;
            header?: {
                "If-None-Match"?: string;
            };
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    ETag?: string;
                    [name: string]: unknown;
                };
                content: {
                    "application/octet-stream": string;
                };
            };
            /** @description Aturan bawaan dipilih. */
            204: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            /** @description Paket belum berubah. */
            304: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            503: components["responses"]["Error503"];
        };
    };
    downloadSignatureCatalog: {
        parameters: {
            query?: never;
            header?: {
                "If-None-Match"?: string;
            };
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    ETag?: string;
                    [name: string]: unknown;
                };
                content: {
                    "application/octet-stream": string;
                };
            };
            /** @description Tidak ada katalog signature yang dipilih; agent menghapus katalog lokal. */
            204: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            /** @description Paket belum berubah. */
            304: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            503: components["responses"]["Error503"];
        };
    };
    getAgentTarget: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["id"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["AgentTarget"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            405: components["responses"]["Error405"];
            503: components["responses"]["Error503"];
        };
    };
    reportTargetInventory: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["id"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["InventoryReport"];
            };
        };
        responses: {
            /** @description Snapshot diterima atau sudah diproses. */
            204: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            404: components["responses"]["Error404"];
            409: components["responses"]["Error409"];
            413: components["responses"]["Error413"];
            503: components["responses"]["Error503"];
        };
    };
    reportTargetObservations: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["id"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["ObservationBatch"];
            };
        };
        responses: {
            /** @description Laporan diterima. */
            204: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            404: components["responses"]["Error404"];
            413: components["responses"]["Error413"];
            503: components["responses"]["Error503"];
        };
    };
    reportTargetValidation: {
        parameters: {
            query?: never;
            header?: {
                /** @description Versi operasi agent. Header yang tidak dikirim memakai kontrak v1. */
                "X-HeemalScan-Protocol"?: string;
            };
            path: {
                id: components["parameters"]["id"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["TargetValidation"];
            };
        };
        responses: {
            /** @description Hasil validasi diproses. */
            204: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            405: components["responses"]["Error405"];
            409: components["responses"]["Error409"];
            426: components["responses"]["Error426"];
            503: components["responses"]["Error503"];
        };
    };
    checkQuarantineAllowance: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["id"];
                sha256: components["schemas"]["Sha256"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["QuarantineAllowance"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            404: components["responses"]["Error404"];
            503: components["responses"]["Error503"];
        };
    };
    listAdvisorySources: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Status sumber advisori. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["AdvisoryStatus"];
                };
            };
            401: components["responses"]["Error401"];
            503: components["responses"]["Error503"];
        };
    };
    resumeAdvisorySource: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                source: "osv-go" | "osv-npm" | "osv-packagist" | "osv-pypi" | "ubuntu-2604-oci";
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            204: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            503: components["responses"]["Error503"];
        };
    };
    rollbackAdvisoryDataset: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                source: "osv-go" | "osv-npm" | "osv-packagist" | "osv-pypi" | "ubuntu-2604-oci";
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["AdvisoryRollback"];
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            204: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            409: components["responses"]["Error409"];
            503: components["responses"]["Error503"];
        };
    };
    createEnrollmentToken: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["EnrollmentTokenCreate"];
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            201: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["EnrollmentToken"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            405: components["responses"]["Error405"];
            413: components["responses"]["Error413"];
            415: components["responses"]["Error415"];
            429: components["responses"]["Error429"];
            503: components["responses"]["Error503"];
        };
    };
    enrollAgent: {
        parameters: {
            query?: never;
            header?: {
                /** @description Versi operasi agent. Header yang tidak dikirim memakai kontrak v1. */
                "X-HeemalScan-Protocol"?: string;
            };
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["Enrollment"];
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            201: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["IssuedCertificate"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            405: components["responses"]["Error405"];
            409: components["responses"]["Error409"];
            413: components["responses"]["Error413"];
            415: components["responses"]["Error415"];
            426: components["responses"]["Error426"];
            429: components["responses"]["Error429"];
            503: components["responses"]["Error503"];
        };
    };
    listAgents: {
        parameters: {
            query?: {
                cursor?: components["parameters"]["cursor"];
                limit?: components["parameters"]["limit"];
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["AgentPage"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            405: components["responses"]["Error405"];
            503: components["responses"]["Error503"];
        };
    };
    revokeAgent: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["id"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            204: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            405: components["responses"]["Error405"];
            503: components["responses"]["Error503"];
        };
    };
    listConfigurationAudit: {
        parameters: {
            query?: {
                cursor?: components["parameters"]["cursor"];
                limit?: components["parameters"]["limit"];
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["ConfigurationAuditPage"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            405: components["responses"]["Error405"];
            503: components["responses"]["Error503"];
        };
    };
    inviteAccount: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["AccountInvitation"];
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            201: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["ExpiringToken"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            405: components["responses"]["Error405"];
            409: components["responses"]["Error409"];
            413: components["responses"]["Error413"];
            415: components["responses"]["Error415"];
            429: components["responses"]["Error429"];
            503: components["responses"]["Error503"];
        };
    };
    createLoginChallenge: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["Login"];
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            202: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["LoginChallenge"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            405: components["responses"]["Error405"];
            413: components["responses"]["Error413"];
            415: components["responses"]["Error415"];
            429: components["responses"]["Error429"];
            503: components["responses"]["Error503"];
        };
    };
    revokeSession: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            204: {
                headers: {
                    /** @description Cookie sesi Secure, HttpOnly dan SameSite=Strict. */
                    "Set-Cookie"?: string;
                    [name: string]: unknown;
                };
                content?: never;
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            405: components["responses"]["Error405"];
            429: components["responses"]["Error429"];
            503: components["responses"]["Error503"];
        };
    };
    verifyMfa: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["Mfa"];
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    /** @description Cookie sesi Secure dan HttpOnly. */
                    "Set-Cookie"?: string;
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Session"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            405: components["responses"]["Error405"];
            413: components["responses"]["Error413"];
            415: components["responses"]["Error415"];
            429: components["responses"]["Error429"];
            503: components["responses"]["Error503"];
        };
    };
    getSession: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Session"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            405: components["responses"]["Error405"];
            503: components["responses"]["Error503"];
        };
    };
    finishAccountSetup: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["SetupFinish"];
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            201: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["SetupRecovery"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            405: components["responses"]["Error405"];
            409: components["responses"]["Error409"];
            413: components["responses"]["Error413"];
            415: components["responses"]["Error415"];
            429: components["responses"]["Error429"];
            503: components["responses"]["Error503"];
        };
    };
    startAccountSetup: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["SetupStart"];
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["SetupSecret"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            405: components["responses"]["Error405"];
            413: components["responses"]["Error413"];
            415: components["responses"]["Error415"];
            429: components["responses"]["Error429"];
            503: components["responses"]["Error503"];
        };
    };
    replaceTargetGrants: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["id"];
                targetId: components["parameters"]["targetId"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["TargetGrants"];
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            204: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            405: components["responses"]["Error405"];
            413: components["responses"]["Error413"];
            415: components["responses"]["Error415"];
            503: components["responses"]["Error503"];
        };
    };
    getConfiguration: {
        parameters: {
            query?: {
                /** @description Wajib untuk agent dan target. Kosong untuk global. */
                id?: components["parameters"]["configurationResource"];
            };
            header?: never;
            path: {
                scope: components["parameters"]["configurationScope"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["ConfigurationRevision"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            405: components["responses"]["Error405"];
            503: components["responses"]["Error503"];
        };
    };
    saveConfiguration: {
        parameters: {
            query?: {
                /** @description Wajib untuk agent dan target. Kosong untuk global. */
                id?: components["parameters"]["configurationResource"];
            };
            header?: never;
            path: {
                scope: components["parameters"]["configurationScope"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["ConfigurationSave"];
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    /** @description ID korelasi perubahan. */
                    "X-Correlation-ID"?: components["schemas"]["Id"];
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["ConfigurationRevision"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            405: components["responses"]["Error405"];
            409: components["responses"]["Error409"];
            413: components["responses"]["Error413"];
            415: components["responses"]["Error415"];
            503: components["responses"]["Error503"];
        };
    };
    getConfigurationSchema: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["ConfigurationSchema"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            405: components["responses"]["Error405"];
            503: components["responses"]["Error503"];
        };
    };
    listFindings: {
        parameters: {
            query?: {
                cursor?: components["parameters"]["cursor"];
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["ScanObservationPage"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            503: components["responses"]["Error503"];
        };
    };
    getGitAgentAllowlist: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                agentId: components["schemas"]["Id"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["GitAgentAllowlist"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            405: components["responses"]["Error405"];
            503: components["responses"]["Error503"];
        };
    };
    updateGitAgentAllowlist: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                agentId: components["schemas"]["Id"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["GitAgentAllowlistUpdate"];
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["GitAgentAllowlist"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            409: components["responses"]["Error409"];
            503: components["responses"]["Error503"];
        };
    };
    getGitAgentKnownHosts: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                agentId: components["schemas"]["Id"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["GitKnownHosts"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            405: components["responses"]["Error405"];
            503: components["responses"]["Error503"];
        };
    };
    updateGitAgentKnownHosts: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                agentId: components["schemas"]["Id"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["GitKnownHostsUpdate"];
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["GitKnownHosts"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            405: components["responses"]["Error405"];
            429: components["responses"]["Error429"];
            503: components["responses"]["Error503"];
        };
    };
    listGitCredentials: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["GitCredentialList"];
                };
            };
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            405: components["responses"]["Error405"];
            503: components["responses"]["Error503"];
        };
    };
    createGitCredential: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["GitCredentialCreate"];
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            201: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["GitCredential"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            409: components["responses"]["Error409"];
            503: components["responses"]["Error503"];
        };
    };
    revokeGitCredential: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["id"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil tanpa isi respons. */
            204: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            409: components["responses"]["Error409"];
            503: components["responses"]["Error503"];
        };
    };
    rotateGitCredential: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["id"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["GitCredentialRotate"];
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["GitCredential"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            409: components["responses"]["Error409"];
            503: components["responses"]["Error503"];
        };
    };
    listGitFindings: {
        parameters: {
            query?: {
                limit?: number;
                offset?: number;
                repository_id?: components["schemas"]["Id"];
                severity?: "info" | "low" | "medium" | "high" | "critical";
                status?: "new" | "reviewed" | "ignored";
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["GitFindingList"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            405: components["responses"]["Error405"];
            503: components["responses"]["Error503"];
        };
    };
    listGitFindingOccurrences: {
        parameters: {
            query?: {
                limit?: number;
                offset?: number;
            };
            header?: never;
            path: {
                id: components["parameters"]["id"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["GitFindingOccurrenceList"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            409: components["responses"]["Error409"];
            503: components["responses"]["Error503"];
        };
    };
    saveGitFindingPlan: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["id"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["GitPlanInput"];
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["GitPlan"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            409: components["responses"]["Error409"];
            503: components["responses"]["Error503"];
        };
    };
    updateGitFindingStatus: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["id"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["GitFindingStatusUpdate"];
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["GitFinding"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            405: components["responses"]["Error405"];
            409: components["responses"]["Error409"];
            429: components["responses"]["Error429"];
            503: components["responses"]["Error503"];
        };
    };
    listGitPlanNotices: {
        parameters: {
            query?: {
                limit?: number;
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["GitPlanNoticeList"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            409: components["responses"]["Error409"];
            503: components["responses"]["Error503"];
        };
    };
    readGitPlanNotice: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["id"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            204: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            409: components["responses"]["Error409"];
            503: components["responses"]["Error503"];
        };
    };
    listGitRepositories: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["GitRepositoryList"];
                };
            };
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            405: components["responses"]["Error405"];
            503: components["responses"]["Error503"];
        };
    };
    createGitRepository: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["GitRepositoryCreate"];
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            201: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["GitRepository"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            409: components["responses"]["Error409"];
            503: components["responses"]["Error503"];
        };
    };
    getGitRepository: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["id"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["GitRepository"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            405: components["responses"]["Error405"];
            503: components["responses"]["Error503"];
        };
    };
    updateGitRepository: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["id"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["GitRepositoryUpdate"];
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["GitRepository"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            405: components["responses"]["Error405"];
            409: components["responses"]["Error409"];
            429: components["responses"]["Error429"];
            503: components["responses"]["Error503"];
        };
    };
    disableGitRepository: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["id"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil tanpa isi respons. */
            204: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            409: components["responses"]["Error409"];
            503: components["responses"]["Error503"];
        };
    };
    listGitGrants: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["id"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["GitGrantList"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            409: components["responses"]["Error409"];
            503: components["responses"]["Error503"];
        };
    };
    setGitGrants: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["id"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["UpdateGitGrantsRequest"];
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["GitGrantList"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            409: components["responses"]["Error409"];
            503: components["responses"]["Error503"];
        };
    };
    listGitPRReports: {
        parameters: {
            query?: {
                limit?: number;
            };
            header?: never;
            path: {
                id: components["parameters"]["id"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["GitPRReportList"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            409: components["responses"]["Error409"];
            503: components["responses"]["Error503"];
        };
    };
    retryGitPRReport: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["id"];
                scanId: components["schemas"]["Id"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            202: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["GitPRReport"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            409: components["responses"]["Error409"];
            503: components["responses"]["Error503"];
        };
    };
    listGitScans: {
        parameters: {
            query?: {
                /** @description Filter scan pohon terkini atau riwayat. */
                include_history?: boolean;
                /** @description Jumlah scan per halaman. */
                limit?: number;
                /** @description Offset hasil scan. */
                offset?: number;
                /** @description Filter status scan. */
                status?: "queued" | "running" | "completed" | "partial" | "failed" | "canceled";
            };
            header?: never;
            path: {
                id: components["parameters"]["id"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["GitScanList"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            405: components["responses"]["Error405"];
            503: components["responses"]["Error503"];
        };
    };
    createGitScan: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["id"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["GitScanCreate"];
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            202: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["GitScan"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            409: components["responses"]["Error409"];
            503: components["responses"]["Error503"];
        };
    };
    getGitScan: {
        parameters: {
            query?: {
                /** @description Filter kategori temuan. */
                category?: string;
                /** @description Filter commit SHA temuan. */
                commit_sha?: string;
                /** @description Jumlah temuan per halaman. */
                limit?: number;
                /** @description Offset hasil temuan. */
                offset?: number;
                /** @description Filter tingkat temuan. */
                severity?: "info" | "low" | "medium" | "high" | "critical";
            };
            header?: never;
            path: {
                id: components["parameters"]["id"];
                scanId: components["schemas"]["Id"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["GitScanDetail"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            405: components["responses"]["Error405"];
            503: components["responses"]["Error503"];
        };
    };
    cancelGitScan: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["id"];
                scanId: components["schemas"]["Id"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["GitScan"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            405: components["responses"]["Error405"];
            409: components["responses"]["Error409"];
            429: components["responses"]["Error429"];
            503: components["responses"]["Error503"];
        };
    };
    retryGitScan: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["id"];
                scanId: components["schemas"]["Id"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            202: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["GitScan"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            405: components["responses"]["Error405"];
            409: components["responses"]["Error409"];
            429: components["responses"]["Error429"];
            503: components["responses"]["Error503"];
        };
    };
    testGitRepository: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["id"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            202: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["GitScan"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            405: components["responses"]["Error405"];
            409: components["responses"]["Error409"];
            429: components["responses"]["Error429"];
            503: components["responses"]["Error503"];
        };
    };
    enableGitWebhook: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["id"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["GitWebhookConfig"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            405: components["responses"]["Error405"];
            409: components["responses"]["Error409"];
            429: components["responses"]["Error429"];
            503: components["responses"]["Error503"];
        };
    };
    disableGitWebhook: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["id"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil tanpa isi respons. */
            204: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            405: components["responses"]["Error405"];
            429: components["responses"]["Error429"];
            503: components["responses"]["Error503"];
        };
    };
    listGitWebhookDeliveries: {
        parameters: {
            query?: {
                limit?: number;
            };
            header?: never;
            path: {
                id: components["parameters"]["id"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["GitWebhookDeliveryList"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            405: components["responses"]["Error405"];
            503: components["responses"]["Error503"];
        };
    };
    retryGitWebhookDelivery: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                deliveryId: string;
                id: components["parameters"]["id"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            202: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["GitWebhookResult"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            405: components["responses"]["Error405"];
            409: components["responses"]["Error409"];
            429: components["responses"]["Error429"];
            503: components["responses"]["Error503"];
        };
    };
    getGitScanSummary: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["GitScanSummary"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            405: components["responses"]["Error405"];
            503: components["responses"]["Error503"];
        };
    };
    receiveGitWebhook: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["id"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    [key: string]: unknown;
                };
            };
        };
        responses: {
            /** @description Webhook diterima. */
            202: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["GitWebhookResult"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            405: components["responses"]["Error405"];
            413: components["responses"]["Error413"];
            429: components["responses"]["Error429"];
            503: components["responses"]["Error503"];
        };
    };
    listJobs: {
        parameters: {
            query?: {
                cursor?: components["parameters"]["cursor"];
                limit?: components["parameters"]["limit"];
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Halaman pekerjaan dan hasil jadwal. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["JobPage"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            405: components["responses"]["Error405"];
            503: components["responses"]["Error503"];
        };
    };
    requestCancellation: {
        parameters: {
            query?: never;
            header: {
                "Idempotency-Key": components["parameters"]["key"];
            };
            path: {
                id: components["parameters"]["id"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            202: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Job"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            405: components["responses"]["Error405"];
            409: components["responses"]["Error409"];
            503: components["responses"]["Error503"];
        };
    };
    licenseStatus: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["License"];
                };
            };
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            503: components["responses"]["Error503"];
        };
    };
    activateLicense: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["LicenseActivate"];
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            201: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["License"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            409: components["responses"]["Error409"];
            429: components["responses"]["Error429"];
            503: components["responses"]["Error503"];
        };
    };
    importLicense: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/octet-stream": string;
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            201: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["License"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            409: components["responses"]["Error409"];
            413: components["responses"]["Error413"];
            415: components["responses"]["Error415"];
            429: components["responses"]["Error429"];
            503: components["responses"]["Error503"];
        };
    };
    importLicenseRevocation: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/octet-stream": string;
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            201: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["License"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            409: components["responses"]["Error409"];
            413: components["responses"]["Error413"];
            415: components["responses"]["Error415"];
            429: components["responses"]["Error429"];
            503: components["responses"]["Error503"];
        };
    };
    listNotificationChannels: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["NotificationChannelList"];
                };
            };
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            503: components["responses"]["Error503"];
        };
    };
    deleteNotificationChannel: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["schemas"]["Id"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["NotificationVersion"];
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            204: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            409: components["responses"]["Error409"];
            415: components["responses"]["Error415"];
            429: components["responses"]["Error429"];
            503: components["responses"]["Error503"];
        };
    };
    rotateNotificationSecret: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["schemas"]["Id"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["NotificationVersion"];
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["NotificationChannelResult"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            409: components["responses"]["Error409"];
            415: components["responses"]["Error415"];
            429: components["responses"]["Error429"];
            503: components["responses"]["Error503"];
        };
    };
    testNotificationChannel: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["schemas"]["Id"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Hasil pengiriman uji. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["NotificationTestResult"];
                };
            };
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            429: components["responses"]["Error429"];
            503: components["responses"]["Error503"];
        };
    };
    updateNotificationChannel: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["schemas"]["Id"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["NotificationChannelInput"];
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["NotificationChannelResult"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            409: components["responses"]["Error409"];
            415: components["responses"]["Error415"];
            429: components["responses"]["Error429"];
            503: components["responses"]["Error503"];
        };
    };
    createNotificationChannel: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["NotificationChannelInput"];
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            201: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["NotificationChannelResult"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            415: components["responses"]["Error415"];
            429: components["responses"]["Error429"];
            503: components["responses"]["Error503"];
        };
    };
    listQuarantineItems: {
        parameters: {
            query?: {
                cursor?: components["schemas"]["Id"];
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["QuarantinePage"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            503: components["responses"]["Error503"];
        };
    };
    requestQuarantineAction: {
        parameters: {
            query?: never;
            header: {
                "Idempotency-Key": components["parameters"]["key"];
            };
            path: {
                id: components["parameters"]["id"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["QuarantineAction"];
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            202: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["QuarantineActionAck"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            409: components["responses"]["Error409"];
            503: components["responses"]["Error503"];
        };
    };
    createRemediationPlan: {
        parameters: {
            query?: never;
            header: {
                "Idempotency-Key": components["parameters"]["key"];
            };
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["RemediationPlanCreate"];
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            201: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["RemediationPlan"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            409: components["responses"]["Error409"];
            429: components["responses"]["Error429"];
            500: components["responses"]["Error500"];
        };
    };
    requestScan: {
        parameters: {
            query?: never;
            header: {
                "Idempotency-Key": components["parameters"]["key"];
            };
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["ScanCreate"];
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            202: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Job"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            405: components["responses"]["Error405"];
            409: components["responses"]["Error409"];
            413: components["responses"]["Error413"];
            415: components["responses"]["Error415"];
            503: components["responses"]["Error503"];
        };
    };
    getSystemStatus: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["SystemStatus"];
                };
            };
        };
    };
    listTargets: {
        parameters: {
            query?: {
                cursor?: components["parameters"]["cursor"];
                limit?: components["parameters"]["limit"];
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["TargetPage"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            405: components["responses"]["Error405"];
            503: components["responses"]["Error503"];
        };
    };
    createTarget: {
        parameters: {
            query?: never;
            header: {
                "Idempotency-Key": components["parameters"]["key"];
            };
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["TargetCreate"];
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            201: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Target"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            409: components["responses"]["Error409"];
            503: components["responses"]["Error503"];
        };
    };
    getTarget: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["id"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Target"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            405: components["responses"]["Error405"];
            503: components["responses"]["Error503"];
        };
    };
    disableTarget: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["id"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Target nonaktif. */
            204: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            405: components["responses"]["Error405"];
            503: components["responses"]["Error503"];
        };
    };
    getTargetInventory: {
        parameters: {
            query?: {
                offset?: number;
                snapshot?: components["schemas"]["Id"];
            };
            header?: never;
            path: {
                id: components["parameters"]["id"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Snapshot inventaris. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["InventoryPage"];
                };
            };
            /** @description Belum ada snapshot untuk target. */
            204: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            503: components["responses"]["Error503"];
        };
    };
    markRemediationNotificationRead: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["schemas"]["Id"];
                notice: components["schemas"]["Id"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            204: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            429: components["responses"]["Error429"];
            503: components["responses"]["Error503"];
        };
    };
    listTargetRemediationPlans: {
        parameters: {
            query?: {
                cursor?: components["schemas"]["Id"];
                finding?: components["schemas"]["Id"];
            };
            header?: never;
            path: {
                id: components["schemas"]["Id"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["RemediationWorkspace"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            429: components["responses"]["Error429"];
            503: components["responses"]["Error503"];
        };
    };
    updateTargetRemediationPlan: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                finding: components["schemas"]["Id"];
                id: components["schemas"]["Id"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["RemediationPlanUpdate"];
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["RemediationPlan"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            409: components["responses"]["Error409"];
            413: components["responses"]["Error413"];
            415: components["responses"]["Error415"];
            429: components["responses"]["Error429"];
            503: components["responses"]["Error503"];
        };
    };
    getTargetVulnerabilities: {
        parameters: {
            query?: {
                check?: components["schemas"]["Id"];
                offset?: number;
            };
            header?: never;
            path: {
                id: components["parameters"]["id"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Snapshot pencocokan terbaru. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["VulnerabilityPage"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            409: components["responses"]["Error409"];
            503: components["responses"]["Error503"];
        };
    };
    importAdvisoryPackage: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/octet-stream": string;
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            204: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            409: components["responses"]["Error409"];
            413: components["responses"]["Error413"];
            415: components["responses"]["Error415"];
            /** @description Permintaan advisori tidak dapat diproses. */
            422: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            503: components["responses"]["Error503"];
        };
    };
    listSignedUpdates: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": {
                        items: components["schemas"]["UpdatePackage"][];
                    };
                };
            };
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            503: components["responses"]["Error503"];
        };
    };
    downloadStagedSoftware: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["schemas"]["Id"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/octet-stream": string;
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            409: components["responses"]["Error409"];
            422: components["responses"]["Error422"];
            503: components["responses"]["Error503"];
        };
    };
    importSignedUpdate: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/octet-stream": string;
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            201: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["UpdateManifest"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            409: components["responses"]["Error409"];
            413: components["responses"]["Error413"];
            415: components["responses"]["Error415"];
            422: components["responses"]["Error422"];
            429: components["responses"]["Error429"];
            503: components["responses"]["Error503"];
        };
    };
    rollbackSignedUpdate: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["UpdateRollback"];
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            204: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            409: components["responses"]["Error409"];
            422: components["responses"]["Error422"];
            429: components["responses"]["Error429"];
            503: components["responses"]["Error503"];
        };
    };
    listDashboardUploads: {
        parameters: {
            query?: {
                cursor?: components["parameters"]["cursor"];
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Riwayat upload privat. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["UploadPage"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            503: components["responses"]["Error503"];
        };
    };
    uploadForScan: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "multipart/form-data": components["schemas"]["Upload"];
            };
        };
        responses: {
            /** @description File diterima dan job terdaftar. */
            202: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["UploadRecord"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            413: components["responses"]["Error413"];
            415: components["responses"]["Error415"];
            429: components["responses"]["Error429"];
            503: components["responses"]["Error503"];
        };
    };
    getDashboardUpload: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["id"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Detail upload privat. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["UploadRecord"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            503: components["responses"]["Error503"];
        };
    };
    downloadDashboardUpload: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["id"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description File asli sebagai lampiran. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/octet-stream": string;
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            503: components["responses"]["Error503"];
        };
    };
    previewDashboardUpload: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["id"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Teks sampai 4096 byte. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["UploadPreview"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            409: components["responses"]["Error409"];
            503: components["responses"]["Error503"];
        };
    };
    listWhitelistEntries: {
        parameters: {
            query?: {
                cursor?: components["schemas"]["Id"];
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["WhitelistPage"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            503: components["responses"]["Error503"];
        };
    };
    createWhitelistEntry: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["WhitelistCreate"];
            };
        };
        responses: {
            /** @description Operasi berhasil. */
            201: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["WhitelistEntry"];
                };
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            503: components["responses"]["Error503"];
        };
    };
    revokeWhitelistEntry: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["id"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Tidak ada konten. */
            204: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            400: components["responses"]["Error400"];
            401: components["responses"]["Error401"];
            403: components["responses"]["Error403"];
            404: components["responses"]["Error404"];
            503: components["responses"]["Error503"];
        };
    };
    getLiveness: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operasi berhasil. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Liveness"];
                };
            };
        };
    };
    getMaintenanceState: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Status pemeliharaan. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": {
                        /** @enum {string} */
                        mode: "active" | "drain" | "frozen";
                    };
                };
            };
        };
    };
    getReadiness: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Database dan queue dapat diakses. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Ready"];
                };
            };
            /** @description Database atau queue belum tersedia. */
            503: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Readiness"];
                };
            };
        };
    };
}
