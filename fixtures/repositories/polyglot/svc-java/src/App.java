import java.security.MessageDigest;
import java.sql.Statement;

class App {
    void run(String name, Statement s) throws Exception {
        Runtime r = Runtime.getRuntime();
        r.exec(name);
        s.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
        MessageDigest.getInstance("MD5");
    }
}
class Safe {
    void ok(Statement s) throws Exception {
        s.executeQuery("SELECT 1 " + "FROM dual");
    }
}
