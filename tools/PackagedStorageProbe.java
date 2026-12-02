import java.nio.file.*;
import java.sql.*;
import java.util.*;
public class PackagedStorageProbe {
 public static void main(String[] args) throws Exception {
  Set<String> drivers = new HashSet<>();
  DriverManager.drivers().forEach(d -> drivers.add(d.getClass().getName()));
  for (String expected : List.of("org.sqlite.JDBC", "org.h2.Driver", "com.mysql.cj.jdbc.Driver")) {
   if (!drivers.contains(expected)) throw new AssertionError("Missing driver: " + expected);
  }
  Path folder = Files.createTempDirectory("voidauth-packaged-");
  for (String url : List.of("jdbc:sqlite:" + folder.resolve("accounts.db"), "jdbc:h2:mem:voidauth_probe")) {
   try (Connection connection = DriverManager.getConnection(url); Statement statement = connection.createStatement()) {
    statement.executeUpdate("CREATE TABLE probe (id INTEGER PRIMARY KEY, value_text VARCHAR(32))");
    statement.executeUpdate("INSERT INTO probe VALUES (1, 'verified')");
    try (ResultSet row = statement.executeQuery("SELECT value_text FROM probe WHERE id=1")) {
     if (!row.next() || !row.getString(1).equals("verified")) throw new AssertionError("Persistence failed");
    }
   }
  }
  System.out.println("Packaged SQLite/H2 connections passed; MySQL driver discovered.");
 }
}
