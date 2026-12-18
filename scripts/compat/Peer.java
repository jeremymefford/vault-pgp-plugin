import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPApi;

public class Peer {
    static final byte[] TEXT = "OpenPGP exchange\n".getBytes(StandardCharsets.UTF_8);

    public static void main(String[] args) throws Exception {
        var pgp = new BcOpenPGPApi();
        var peer = pgp.readKeyOrCertificate().parseCertificate(Files.readAllBytes(Path.of("go.pub")));
        try (var sig = Files.newInputStream(Path.of("go.sig"))) {
            var results = pgp.verifyDetachedSignature().addVerificationCertificate(peer)
                .addSignatures(sig).process(new ByteArrayInputStream(TEXT));
            if (results.size() != 1 || !results.getFirst().isValid()) {
                throw new AssertionError("Go signature invalid");
            }
        }

        String uid = "BC <bc@example.test>";
        var key = switch (args[0]) {
            case "gnupg" -> pgp.generateKey(4)
                .withPrimaryKey(g -> g.generateLegacyEd25519KeyPair())
                .addUserId(uid)
                .addSigningSubkey(g -> g.generateLegacyEd25519KeyPair())
                .addEncryptionSubkey(g -> g.generateLegacyX25519KeyPair())
                .build();
            case "legacy-rsa" -> pgp.generateKey(4).compositeRSAKey(3072, uid).build();
            case "pqc-hybrid" -> pgp.generateKey(6).mlDsa65Ed25519MlKem768X25519Key(uid).build();
            case "pqc-high" -> pgp.generateKey(6).mlDsa87Ed448MlKem1024X448Key(uid).build();
            default -> throw new IllegalArgumentException();
        };
        Files.write(Path.of("peer.pub"), key.toCertificate().getEncoded());
        var sig = pgp.createDetachedSignature().addSigningKey(key).sign(new ByteArrayInputStream(TEXT));
        Files.write(Path.of("peer.sig"), sig.getFirst().getEncoded());
        try (var file = Files.newOutputStream(Path.of("peer.pgp"));
             var out = pgp.signAndOrEncryptMessage().setArmored(false)
                 .addEncryptionCertificate(peer).open(file)) {
            out.write(TEXT);
        }

        System.out.println("ready");
        if (System.in.read() != -1) throw new AssertionError("expected EOF");
        try (var file = Files.newInputStream(Path.of("go.pgp"));
             var message = pgp.decryptAndOrVerifyMessage().addDecryptionKey(key).process(file)) {
            if (!Arrays.equals(message.readAllBytes(), TEXT)) throw new AssertionError("wrong plaintext");
        }
    }
}
