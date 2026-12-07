/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container.users;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.Locale;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.owasp.webgoat.container.WebGoat;
import org.owasp.webgoat.container.i18n.Language;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

/**
 * Negative security tests for the administration endpoints ({@code /service/admin/**}).
 *
 * <p>Unlike {@link AdminControllerTest}, which uses a standalone MockMvc without security, these
 * tests load the full application context and apply the Spring Security filter chain, so they
 * verify that the system rejects what it must reject:
 *
 * <ul>
 *   <li>Authentication: a request without a session is rejected (401).
 *   <li>Authorization: a regular user cannot call admin functions (403).
 *   <li>Input validation: malicious usernames are rejected and modify no account (4xx).
 *   <li>Error handling: an internal failure does not leak exception details.
 * </ul>
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.MOCK, classes = WebGoat.class)
@TestPropertySource(
    locations = {
      "classpath:/application-webgoat.properties",
      "classpath:/application-webgoat-test.properties"
    })
class AdminControllerSecurityTest {

  @Autowired private WebApplicationContext wac;
  @MockitoSpyBean private UserService userService;
  @MockitoBean private Language language;
  @MockitoBean private ClientRegistrationRepository clientRegistrationRepository;

  private MockMvc mockMvc;

  @BeforeEach
  void setUp() {
    when(language.getLocale()).thenReturn(Locale.getDefault());
    mockMvc = MockMvcBuilders.webAppContextSetup(wac).apply(springSecurity()).build();
  }

  /** Authentication: without a session the admin API answers 401 instead of returning data. */
  @Test
  void requestWithoutSessionIsRejected() throws Exception {
    mockMvc
        .perform(get("/service/admin/users").header("X-Requested-With", "XMLHttpRequest"))
        .andExpect(status().isUnauthorized());
  }

  /** Authorization: an authenticated user without the admin role cannot reset passwords. */
  @Test
  @WithMockUser(username = "regularuser", authorities = WebGoatUser.ROLE_USER)
  void regularUserCannotResetPasswords() throws Exception {
    mockMvc
        .perform(post("/service/admin/users/someone/reset-password"))
        .andExpect(status().isForbidden());
  }

  /**
   * Input validation: malicious or malformed usernames are rejected (400 by the request firewall or
   * 404 because they never match an existing account) and never reach a 2xx response.
   */
  @ParameterizedTest
  @ValueSource(
      strings = {
        "' OR '1'='1",
        "admin'--",
        "<script>alert(1)</script>",
        "%",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
      })
  @WithMockUser(username = "adminuser", authorities = WebGoatUser.ROLE_ADMIN)
  void maliciousUsernameIsRejected(String username) throws Exception {
    mockMvc
        .perform(get("/service/admin/users/{username}", username))
        .andExpect(status().is4xxClientError());

    mockMvc
        .perform(post("/service/admin/users/{username}/reset-password", username))
        .andExpect(status().is4xxClientError());
  }

  /** Error handling: an internal failure is answered without exposing exception details. */
  @Test
  @WithMockUser(username = "adminuser", authorities = WebGoatUser.ROLE_ADMIN)
  void internalErrorDoesNotExposeDetails() throws Exception {
    doThrow(new IllegalStateException("fallo en BD: tabla CONTAINER.WEB_GOAT_USER"))
        .when(userService)
        .resetPassword(eq("broken"), anyString());

    mockMvc
        .perform(post("/service/admin/users/broken/reset-password"))
        .andExpect(status().isNotFound())
        .andExpect(content().string(not(containsString("IllegalStateException"))))
        .andExpect(content().string(not(containsString("fallo en BD"))));
  }
}
