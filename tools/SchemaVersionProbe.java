import java.nio.file.Path;
import java.sql.DriverManager;

/** Read-only check of local test database migrations. */
public final class SchemaVersionProbe {
    public static void main(String[] files) throws Exception {
        for (String file : files) {
            Path path = Path.of(file).toAbsolutePath();
            try (var connection = DriverManager.getConnection("jdbc:sqlite:" + path);
                    var statement = connection.createStatement();
                    var versions = statement.executeQuery("SELECT version FROM schema_migrations ORDER BY version")) {
                StringBuilder result = new StringBuilder();
                while (versions.next()) {
                    if (!result.isEmpty()) result.append(',');
                    result.append(versions.getInt(1));
                }
                try (var identities = statement.executeQuery("SELECT COUNT(*) FROM account_identities")) {
                    identities.next();
                    int identityCount = identities.getInt(1);
                    try (var accounts = statement.executeQuery("SELECT COUNT(*) FROM accounts")) {
                        accounts.next();
                        int accountCount = accounts.getInt(1);
                        try (var grants = statement.executeQuery("SELECT COUNT(*) FROM trusted_logins")) {
                            grants.next();
                            System.out.println(path + " schema=" + result + " accounts=" + accountCount
                                    + " identities=" + identityCount + " grants=" + grants.getInt(1));
                        }
                    }
                }
            }
        }
    }
}
