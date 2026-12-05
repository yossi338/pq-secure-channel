package dev.pqchannel;

/** Any pqchannel failure: bad key bundle, failed signature, failed decryption, malformed message. */
public class PqcException extends Exception {
    private static final long serialVersionUID = 1L;

    public PqcException(String message) { super(message); }

    public PqcException(String message, Throwable cause) { super(message, cause); }

    /** The gateway already processed a request with this id; it was NOT executed a second time. */
    public static final class DuplicateRequest extends PqcException {
        private static final long serialVersionUID = 1L;

        public DuplicateRequest(String m) { super(m); }
    }
}
