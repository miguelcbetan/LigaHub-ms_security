package com.uc.ms_security;

import com.uc.ms_security.entity.Role;
import com.uc.ms_security.entity.User;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MvcResult;

import java.util.stream.Collectors;
import java.util.stream.LongStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/** HU-GH-01 (CA-18): estado de cuentas por id para el chat. */
class InternalUserStatusTest extends AbstractAuthTest {

    private static final String STATUS = "/api/internal/users/status";

    private String hinchaToken;

    @BeforeEach
    void setUp() throws Exception {
        Role inicial = role(INITIAL_ROLE);
        grant(inicial, "POST", STATUS);
        User ana = localUser("ana@liga.test", true, false);
        assign(ana, inicial);
        hinchaToken = loginToken("ana@liga.test");
    }

    @Test
    void informaSoloElEstadoDeCadaCuenta() throws Exception {
        User activo = localUser("activo@liga.test", true, false);
        User inactivo = localUser("inactivo@liga.test", false, false);
        long inexistente = inactivo.getId() + 1000;

        MvcResult result = status(hinchaToken,
                "[%d,%d,%d,%d]".formatted(activo.getId(), inactivo.getId(), inexistente, activo.getId()));

        assertThat(result.getResponse().getStatus()).isEqualTo(200);
        assertThat(field(result, "$.length()")).isEqualTo("3");
        assertThat(field(result, "$[0].id")).isEqualTo(activo.getId().toString());
        assertThat(field(result, "$[0].active")).isEqualTo("true");
        assertThat(field(result, "$[1].active")).isEqualTo("false");
        assertThat(field(result, "$[2].id")).isEqualTo(String.valueOf(inexistente));
        assertThat(field(result, "$[2].active")).isEqualTo("false");
        assertThat(result.getResponse().getContentAsString())
                .doesNotContain("email")
                .doesNotContain("name");
    }

    @Test
    void rechazaUnaListaVaciaODemasiadoLarga() throws Exception {
        String ids101 = LongStream.rangeClosed(1, 101).mapToObj(Long::toString)
                .collect(Collectors.joining(",", "[", "]"));

        assertThat(status(hinchaToken, "[]").getResponse().getStatus()).isEqualTo(400);
        assertThat(status(hinchaToken, ids101).getResponse().getStatus()).isEqualTo(400);
    }

    @Test
    void exigeToken() throws Exception {
        MvcResult result = mockMvc.perform(post(STATUS)
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"ids\":[1]}")).andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(401);
    }

    @Test
    void rechazaUnRolSinElPermiso() throws Exception {
        User admin = localUser("admin@liga.test", true, false);
        assign(admin, role("ADMIN"));
        String adminToken = loginToken("admin@liga.test");

        assertThat(status(adminToken, "[1]").getResponse().getStatus()).isEqualTo(403);
    }

    private MvcResult status(String token, String ids) throws Exception {
        return mockMvc.perform(post(STATUS)
                .header("Authorization", "Bearer " + token)
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"ids\":%s}".formatted(ids))).andReturn();
    }
}
