package com.uc.ms_security;

import com.uc.ms_security.entity.Role;
import com.uc.ms_security.entity.User;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MvcResult;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/** HU-GH-01: búsqueda interna de una cuenta activa por correo. */
class InternalUserLookupTest extends AbstractAuthTest {

    private static final String LOOKUP = "/api/internal/users/lookup";

    private String hinchaToken;

    @BeforeEach
    void setUp() throws Exception {
        Role inicial = role(INITIAL_ROLE);
        grant(inicial, "POST", LOOKUP);
        User ana = localUser("ana@liga.test", true, false);
        assign(ana, inicial);
        hinchaToken = loginToken("ana@liga.test");
    }

    @Test
    void devuelveElContactoSinDistinguirMayusculas() throws Exception {
        User dairo = localUser("dairo@liga.test", true, false);

        MvcResult result = lookup(hinchaToken, "Dairo@Liga.TEST");

        assertThat(result.getResponse().getStatus()).isEqualTo(200);
        assertThat(field(result, "$.id")).isEqualTo(dairo.getId().toString());
        assertThat(field(result, "$.email")).isEqualTo("dairo@liga.test");
        assertThat(field(result, "$.name")).isEqualTo("Usuario de prueba");
        assertThat(result.getResponse().getContentAsString())
                .doesNotContain("password")
                .doesNotContain("active");
    }

    @Test
    void respondeIgualSiLaCuentaNoExisteOEstaInactiva() throws Exception {
        localUser("inactivo@liga.test", false, false);

        MvcResult inexistente = lookup(hinchaToken, "nadie@liga.test");
        MvcResult inactivo = lookup(hinchaToken, "inactivo@liga.test");

        assertThat(inexistente.getResponse().getStatus()).isEqualTo(404);
        assertThat(inactivo.getResponse().getStatus()).isEqualTo(404);
        assertThat(field(inactivo, "$.message")).isEqualTo(field(inexistente, "$.message"));
    }

    @Test
    void rechazaUnCorreoInvalido() throws Exception {
        assertThat(lookup(hinchaToken, "no-es-correo").getResponse().getStatus()).isEqualTo(400);
    }

    @Test
    void exigeToken() throws Exception {
        MvcResult result = mockMvc.perform(post(LOOKUP)
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"email\":\"ana@liga.test\"}")).andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(401);
    }

    @Test
    void rechazaUnRolSinElPermiso() throws Exception {
        User admin = localUser("admin@liga.test", true, false);
        assign(admin, role("ADMIN"));
        String adminToken = loginToken("admin@liga.test");

        assertThat(lookup(adminToken, "ana@liga.test").getResponse().getStatus()).isEqualTo(403);
    }

    private MvcResult lookup(String token, String email) throws Exception {
        return mockMvc.perform(post(LOOKUP)
                .header("Authorization", "Bearer " + token)
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"email\":\"%s\"}".formatted(email))).andReturn();
    }
}
