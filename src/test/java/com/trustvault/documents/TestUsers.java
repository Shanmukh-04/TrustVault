package com.trustvault.documents;

import java.util.UUID;

import com.trustvault.entity.User;
import com.trustvault.repository.UserRepository;

/** Creates users with unique emails so tests never depend on each other's data. */
final class TestUsers {

    private TestUsers() {
    }

    static User create(UserRepository users, String label) {
        String email = label + "-" + UUID.randomUUID() + "@test.local";
        return users.save(new User(label, email, "{noop}not-used"));
    }
}
