// DEMO CORPUS — intentionally vulnerable Java for SAST validation
package com.demo.admin;

import java.io.*;
import java.sql.*;

public class AdminService {

    private Connection conn;

    // Multi-hop SQL injection: servlet -> lookup -> buildQuery
    public void handleLookup(String customerId) throws SQLException {
        String result = lookup(customerId);
        System.out.println(result);
    }

    private String lookup(String id) {
        return buildQuery(id);
    }

    private String buildQuery(String id) throws SQLException {
        Statement st = conn.createStatement();
        ResultSet rs = st.executeQuery("SELECT * FROM customers WHERE id = " + id);
        return rs.next() ? rs.getString(1) : null;
    }

    // Command injection
    public void handleExec(String host) throws IOException {
        Runtime.getRuntime().exec("ping -c 1 " + host);
    }

    // Safe variant — parameterised
    public String lookupSafe(String id) throws SQLException {
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM customers WHERE id = ?");
        ps.setString(1, id);
        return ps.executeQuery().next() ? "ok" : null;
    }

    // Path traversal
    public byte[] readReport(String name) throws IOException {
        return readFileAt("/var/reports/" + name);
    }

    private byte[] readFileAt(String p) throws IOException {
        FileInputStream in = new FileInputStream(p);
        return in.readAllBytes();
    }
}
