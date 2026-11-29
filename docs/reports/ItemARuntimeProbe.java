import com.aegisj.rt.CipherKit;

/**
 * Cross-process key-consistency probe for ITEM A. Prints the token it produced and
 * decrypts an optional token produced by the *other* classpath configuration:
 *   java -cp <full-classes>   docs\reports\ItemARuntimeProbe.java <token-from-rt-only>
 *   java -cp <rt-only-classes> docs\reports\ItemARuntimeProbe.java <token-from-full>
 * The rt-only classpath contains no com/aegisj/nativebridge classes, which is exactly
 * the situation of the injected runtime inside a protected JAR.
 */
public class ItemARuntimeProbe {
    public static void main(String[] args) {
        long seed = 12345L;
        String owner = "sample/Sample";
        String plain = "AEGISJ-LICENSE-OK";
        String token = CipherKit.encryptString(plain, seed, owner, CipherKit.TIER_STRONG);
        System.out.println("token=" + token);
        System.out.println("selfDecrypt=" + CipherKit.decryptString(token, seed, owner,
                CipherKit.TIER_STRONG));
        if (args.length > 0) {
            System.out.println("externalDecrypt=" + CipherKit.decryptString(args[0], seed, owner,
                    CipherKit.TIER_STRONG));
        }
    }
}
