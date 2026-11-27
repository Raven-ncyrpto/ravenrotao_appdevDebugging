package com.example.appdev_debugging.auth;

import com.example.appdev_debugging.data.InMemoryUserRepository;
import com.example.appdev_debugging.util.Validator;
import org.junit.Test;
import static org.junit.Assert.*;

public class AuthManagerTest {
    @Test public void loginEmailIsCaseInsensitive() {
        AuthManager auth = new AuthManager(new InMemoryUserRepository());
        assertTrue(auth.register("Juan Dela Cruz", "Juan.DelaCruz@Mail.com", "abc12345", "abc12345").isSuccess());
        assertTrue(auth.login("juan.delacruz@mail.COM", "abc12345").isSuccess());
    }

    @Test public void philippinesEmailDomainIsAccepted() {
        assertNull(Validator.validateEmail("juan@school.ph"));
        assertNull(Validator.validateEmail("juan@up.edu.ph"));
    }

    @Test public void passwordMustHaveBothLettersAndNumbers() {
        assertNotNull(Validator.validateNewPassword("abcdefgh"));
        assertNotNull(Validator.validateNewPassword("12345678"));
        assertNull(Validator.validateNewPassword("abcd1234"));
    }

    @Test public void passwordsAreCaseSensitive() {
        AuthManager auth = new AuthManager(new InMemoryUserRepository());
        assertTrue(auth.register("Demo", "demo@example.com", "Password123", "Password123").isSuccess());
        assertFalse(auth.login("demo@example.com", "Password123").isSuccess());
        assertTrue(auth.login("demo@example.com", "Password123").isSuccess());
    }
}
