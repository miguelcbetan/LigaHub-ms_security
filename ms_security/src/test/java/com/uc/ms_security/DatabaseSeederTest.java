package com.uc.ms_security;

import com.uc.ms_security.entity.Role;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.CommandLineRunner;

import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

class DatabaseSeederTest extends AbstractAuthTest {

    private static final String[] PERMISOS_TORNEOS = {
            "POST /torneos",
            "GET /torneos",
            "GET /torneos/{id}/fases",
            "GET /torneos/{id}/desarrollo",
            "GET /torneos/{id}",
            "PATCH /torneos/{id}",
            "DELETE /torneos/{id}"
    };

    private static final String[] PERMISOS_FASES = {
            "POST /fases",
            "GET /fases",
            "GET /fases/{id}",
            "PATCH /fases/{id}",
            "DELETE /fases/{id}"
    };

    private static final String[] PERMISOS_GRUPOS_EQUIPOS = {
            "GET /fases/{id}/equipos",
            "POST /fases/{id}/equipos",
            "DELETE /fases/{id}/equipos/{id}",
            "GET /fases/{id}/partidos"
    };

    private static final String[] PERMISOS_INSCRIPCIONES = {
            "POST /inscripciones",
            "GET /inscripciones/reports/torneo/{torneoId}/count",
            "GET /inscripciones",
            "GET /inscripciones/{id}",
            "PATCH /inscripciones/{id}",
            "DELETE /inscripciones/{id}"
    };

    private static final String[] PERMISOS_ESCENARIOS_TORNEO = {
            "POST /escenarios-torneo",
            "GET /escenarios-torneo/reports/torneo/{torneoId}/count",
            "GET /escenarios-torneo",
            "GET /escenarios-torneo/torneo/{id}",
            "GET /escenarios-torneo/escenario/{id}",
            "GET /escenarios-torneo/{id}",
            "PATCH /escenarios-torneo/{id}",
            "DELETE /escenarios-torneo/{id}"
    };

    private static final String[] PERMISOS_DEPORTES = {
            "GET /deportes",
            "POST /deportes",
            "GET /deportes/{id}",
            "PATCH /deportes/{id}",
            "DELETE /deportes/{id}"
    };

    private static final String[] PERMISOS_EQUIPOS = {
            "POST /equipos",
            "GET /equipos",
            "GET /equipos/{id}",
            "PATCH /equipos/{id}",
            "DELETE /equipos/{id}",
            "GET /equipos-deportes",
            "POST /equipos-deportes",
            "DELETE /equipos-deportes/{id}"
    };

    private static final String[] PERMISOS_JUGADORES = {
            "POST /jugadores",
            "GET /jugadores",
            "GET /jugadores/{id}",
            "GET /jugadores/{id}/perfil",
            "PATCH /jugadores/{id}",
            "DELETE /jugadores/{id}",
            "GET /api/users",
            "GET /api/users/{id}"
    };

    private static final String[] PERMISOS_PLANTILLAS = {
            "GET /equipo-jugador",
            "POST /equipo-jugador",
            "PATCH /equipo-jugador/{id}/retiro"
    };

    private static final String[] PERMISOS_HABILIDADES = {
            "POST /habilidades",
            "GET /habilidades",
            "GET /habilidades/{id}",
            "PATCH /habilidades/{id}",
            "DELETE /habilidades/{id}"
    };

    private static final String[] PERMISOS_HABILIDADES_JUGADOR = {
            "POST /habilidad-jugador",
            "GET /habilidad-jugador",
            "DELETE /habilidad-jugador/{id}"
    };

    private static final String[] PERMISOS_AFICIONADOS_DE_EQUIPO = {
            "GET /equipos/{id}/aficionados"
    };

    /** HU-GC-06: gestión de partidos; los escenarios se listan para asociarlos. */
    private static final String[] PERMISOS_PARTIDOS = {
            "POST /partidos",
            "GET /partidos",
            "GET /partidos/{id}",
            "PATCH /partidos/{id}",
            "DELETE /partidos/{id}",
            "GET /escenarios"
    };

    private static final String[] PERMISOS_PELOTAS = {
            "POST /pelotas",
            "GET /pelotas",
            "GET /pelotas/{id}",
            "PATCH /pelotas/{id}",
            "DELETE /pelotas/{id}",
            "GET /partidos/{id}/pelotas",
            "POST /partidos/{id}/pelotas",
            "DELETE /partidos/{id}/pelotas/{id}"
    };

    /** HU-GC-07: goles (anotaciones) de los partidos. */
    private static final String[] PERMISOS_ANOTACIONES = {
            "POST /anotaciones",
            "GET /anotaciones",
            "GET /anotaciones/{id}",
            "PATCH /anotaciones/{id}",
            "DELETE /anotaciones/{id}"
    };

    /** HU-A: gestión de escenarios y de sus localidades. */
    private static final String[] PERMISOS_ESCENARIOS_LOCALIDADES = {
            "POST /escenarios",
            "GET /escenarios/{id}",
            "PATCH /escenarios/{id}",
            "DELETE /escenarios/{id}",
            "GET /localidades",
            "POST /localidades",
            "GET /localidades/{id}",
            "PATCH /localidades/{id}",
            "DELETE /localidades/{id}"
    };

    private static final String[] PERMISOS_METODOS_PAGO_ADMIN = {
            "GET /metodos-pago-aficionado",
            "POST /metodos-pago-aficionado",
            "GET /metodos-pago-aficionado/{id}",
            "PATCH /metodos-pago-aficionado/{id}",
            "DELETE /metodos-pago-aficionado/{id}",
            "GET /aficionados"
    };

    /** HU-GC-10: CRUD del catálogo de métodos de pago. */
    private static final String[] PERMISOS_CATALOGO_METODOS_PAGO = {
            "GET /metodos-pago",
            "POST /metodos-pago",
            "GET /metodos-pago/{id}",
            "PATCH /metodos-pago/{id}",
            "DELETE /metodos-pago/{id}"
    };

    /** HU-C: gestión de boletos; HU-GC-11: consulta y apertura de apuestas. */
    private static final String[] PERMISOS_BOLETOS_APUESTAS = {
            "GET /boletas",
            "POST /boletas",
            "GET /boletas/{id}",
            "PATCH /boletas/{id}",
            "DELETE /boletas/{id}",
            "GET /apuestas",
            "GET /apuestas/{id}",
            "GET /partidos/{id}/apuestas",
            "PATCH /partidos/{id}/apuestas",
            "POST /partidos/{id}/apuestas/liquidacion"
    };

    private static final String[] PERMISOS_AFICIONADO = {
            "GET /aficionados/me",
            "POST /aficionados/me",
            "GET /aficionados/me/equipos-disponibles",
            "POST /aficionados/me/equipos",
            "POST /aficionados/me/vinculacion/solicitudes",
            "POST /aficionados/me/vinculacion/confirmaciones",
            "DELETE /aficionados/me/equipos/{id}",
            "GET /aficionados/me/metodos-pago",
            "POST /aficionados/me/metodos-pago",
            "PATCH /aficionados/me/metodos-pago/{id}",
            "DELETE /aficionados/me/metodos-pago/{id}",
            "GET /aficionados/me/metodos-pago-disponibles",
            "GET /aficionados/me/partidos-disponibles",
            "GET /aficionados/me/boletas",
            "POST /aficionados/me/boletas",
            "GET /aficionados/me/pagos/{id}",
            "GET /aficionados/me/partidos-apostables",
            "GET /aficionados/me/apuestas",
            "POST /aficionados/me/apuestas",
            "DELETE /aficionados/me/apuestas/{id}",
            "GET /aficionados/me/apuestas/resumen"
    };

    /** HU-GH-01: elegir perfil, completar el de jugador y chatear. */
    private static final String[] PERMISOS_PERFIL_CHAT = {
            "GET /perfiles/me",
            "GET /jugadores/me",
            "POST /jugadores/me",
            "GET /chat/conversaciones",
            "POST /chat/conversaciones",
            "GET /chat/conversaciones/{id}/mensajes",
            "POST /chat/conversaciones/{id}/mensajes",
            "POST /api/internal/users/lookup",
            "POST /api/internal/users/status"
    };

    private static final String[] PERMISOS_SEGUIMIENTO_LECTURA = {
            "GET /posiciones-espaciales",
            "GET /posiciones-espaciales/partido/{id}",
            "GET /posiciones-espaciales/partido/{id}/seguimiento"
    };

    private static final String[] PERMISOS_SEGUIMIENTO_ADMIN = {
            "POST /posiciones-espaciales/partido/{id}/seguimiento",
            "DELETE /posiciones-espaciales/partido/{id}/seguimiento",
            "POST /posiciones-espaciales"
    };

    @Autowired
    @Qualifier("seedDatabase")
    private CommandLineRunner seedDatabase;

    @Test
    void creaElRolAdministradorDeportivoConSusPermisos() throws Exception {
        seedDatabase.run();
        seedDatabase.run();

        Role role = roleRepository.findByNameIgnoreCase("ADMINISTRADOR DEPORTIVO").orElseThrow();
        Set<String> esperados = Stream.of(PERMISOS_TORNEOS, PERMISOS_FASES, PERMISOS_INSCRIPCIONES,
                        PERMISOS_ESCENARIOS_TORNEO, PERMISOS_DEPORTES, PERMISOS_EQUIPOS, PERMISOS_JUGADORES,
                        PERMISOS_PLANTILLAS, PERMISOS_HABILIDADES, PERMISOS_HABILIDADES_JUGADOR,
                        PERMISOS_GRUPOS_EQUIPOS, PERMISOS_AFICIONADOS_DE_EQUIPO, PERMISOS_PARTIDOS,
                        PERMISOS_PELOTAS, PERMISOS_ANOTACIONES, PERMISOS_ESCENARIOS_LOCALIDADES, PERMISOS_METODOS_PAGO_ADMIN,
                        PERMISOS_CATALOGO_METODOS_PAGO, PERMISOS_BOLETOS_APUESTAS,
                        PERMISOS_SEGUIMIENTO_LECTURA, PERMISOS_SEGUIMIENTO_ADMIN)
                .flatMap(Stream::of)
                .collect(Collectors.toSet());

        assertThat(permisosDe("ADMINISTRADOR DEPORTIVO")).isEqualTo(esperados);
        assertThat(rolePermissionRepository.findAllByRoleId(role.getId())).hasSize(esperados.size());
    }

    @Test
    void administradorDeportivoPuedeGestionarYAsignarPelotas() throws Exception {
        seedDatabase.run();

        assertThat(permisosDe("ADMINISTRADOR DEPORTIVO")).contains(PERMISOS_PELOTAS);
        assertThat(permisosDe("ADMIN")).doesNotContain(PERMISOS_PELOTAS);
        assertThat(permisosDe("USUARIO INICIAL")).doesNotContain(PERMISOS_PELOTAS);
    }

    @Test
    void seguimientoEspacialAsignaLecturaATodosLosRolesQueConsultanPartidos() throws Exception {
        seedDatabase.run();

        assertThat(permisosDe("ADMINISTRADOR DEPORTIVO"))
                .contains(PERMISOS_SEGUIMIENTO_LECTURA);
        assertThat(permisosDe("ADMIN")).contains(PERMISOS_SEGUIMIENTO_LECTURA);
        assertThat(permisosDe("USUARIO INICIAL")).contains(PERMISOS_SEGUIMIENTO_LECTURA);
        assertThat(permisosDe("CONSULTOR"))
                .doesNotContainAnyElementsOf(Set.of(PERMISOS_SEGUIMIENTO_LECTURA));
    }

    @Test
    void soloAdministradorDeportivoPuedeIniciarDetenerOPublicarSeguimientoEspacial()
            throws Exception {
        seedDatabase.run();

        assertThat(permisosDe("ADMINISTRADOR DEPORTIVO"))
                .contains(PERMISOS_SEGUIMIENTO_ADMIN);
        assertThat(permisosDe("ADMIN"))
                .doesNotContainAnyElementsOf(Set.of(PERMISOS_SEGUIMIENTO_ADMIN));
        assertThat(permisosDe("USUARIO INICIAL"))
                .doesNotContainAnyElementsOf(Set.of(PERMISOS_SEGUIMIENTO_ADMIN));
        assertThat(permisosDe("CONSULTOR"))
                .doesNotContainAnyElementsOf(Set.of(PERMISOS_SEGUIMIENTO_ADMIN));
    }

    @Test
    void soloAdministradorDeportivoGestionaGoles() throws Exception {
        seedDatabase.run();

        assertThat(permisosDe("ADMINISTRADOR DEPORTIVO")).contains(PERMISOS_ANOTACIONES);
        assertThat(permisosDe("ADMIN")).doesNotContain(PERMISOS_ANOTACIONES);
    }

    @Test
    void soloAdministradorDeportivoGestionaEscenariosYLocalidades() throws Exception {
        seedDatabase.run();

        assertThat(permisosDe("ADMINISTRADOR DEPORTIVO")).contains(PERMISOS_ESCENARIOS_LOCALIDADES);
        assertThat(permisosDe("ADMIN")).doesNotContain(PERMISOS_ESCENARIOS_LOCALIDADES);
        assertThat(permisosDe("USUARIO INICIAL")).doesNotContain(PERMISOS_ESCENARIOS_LOCALIDADES);
    }

    @Test
    void adminYAdministradorDeportivoGestionanElCatalogoDeMetodosDePago() throws Exception {
        seedDatabase.run();

        assertThat(permisosDe("ADMIN")).contains(PERMISOS_CATALOGO_METODOS_PAGO);
        assertThat(permisosDe("ADMINISTRADOR DEPORTIVO")).contains(PERMISOS_CATALOGO_METODOS_PAGO);
        assertThat(permisosDe("USUARIO INICIAL")).doesNotContain(
                "POST /metodos-pago", "PATCH /metodos-pago/{id}", "DELETE /metodos-pago/{id}");
    }

    @Test
    void adminYAdministradorDeportivoAdministranDeportes() throws Exception {
        seedDatabase.run();

        assertThat(permisosDe("ADMIN")).contains(PERMISOS_DEPORTES);
        assertThat(permisosDe("ADMINISTRADOR DEPORTIVO")).contains(PERMISOS_DEPORTES);
    }

    @Test
    void adminYAdministradorDeportivoPuedenConsultarAsignacionesPorTorneoYEscenario()
            throws Exception {
        seedDatabase.run();

        assertThat(permisosDe("ADMIN")).contains(
                "GET /escenarios-torneo/torneo/{id}",
                "GET /escenarios-torneo/escenario/{id}");
        assertThat(permisosDe("ADMINISTRADOR DEPORTIVO")).contains(
                "GET /escenarios-torneo/torneo/{id}",
                "GET /escenarios-torneo/escenario/{id}");
        assertThat(permisosDe("USUARIO INICIAL")).doesNotContain(
                "GET /escenarios-torneo/torneo/{id}",
                "GET /escenarios-torneo/escenario/{id}");
    }

    @Test
    void soloAdministradorDeportivoGestionaEquipos() throws Exception {
        seedDatabase.run();

        assertThat(permisosDe("ADMINISTRADOR DEPORTIVO")).contains(PERMISOS_EQUIPOS);
        // El ADMIN solo lista equipos (para asignarlos a grupos); no los gestiona.
        assertThat(permisosDe("ADMIN")).contains("GET /equipos");
        assertThat(permisosDe("ADMIN")).doesNotContain(
                "POST /equipos",
                "GET /equipos/{id}",
                "PATCH /equipos/{id}",
                "DELETE /equipos/{id}",
                "GET /equipos-deportes",
                "POST /equipos-deportes",
                "DELETE /equipos-deportes/{id}");
    }

    @Test
    void soloAdministradorDeportivoGestionaJugadores() throws Exception {
        seedDatabase.run();

        assertThat(permisosDe("ADMINISTRADOR DEPORTIVO")).contains(PERMISOS_JUGADORES);
        assertThat(permisosDe("ADMIN")).doesNotContain(
                "POST /jugadores",
                "GET /jugadores",
                "GET /jugadores/{id}",
                "PATCH /jugadores/{id}",
                "DELETE /jugadores/{id}");
    }

    @Test
    void soloAdministradorDeportivoAsignaJugadoresAEquipos() throws Exception {
        seedDatabase.run();

        assertThat(permisosDe("ADMINISTRADOR DEPORTIVO")).contains(PERMISOS_PLANTILLAS);
        assertThat(permisosDe("ADMIN")).doesNotContain(PERMISOS_PLANTILLAS);
    }

    @Test
    void soloAdministradorDeportivoGestionaHabilidades() throws Exception {
        seedDatabase.run();

        assertThat(permisosDe("ADMINISTRADOR DEPORTIVO")).contains(PERMISOS_HABILIDADES);
        assertThat(permisosDe("ADMIN")).doesNotContain(PERMISOS_HABILIDADES);
    }

    @Test
    void soloAdministradorDeportivoAsignaHabilidadesAJugadores() throws Exception {
        seedDatabase.run();

        assertThat(permisosDe("ADMINISTRADOR DEPORTIVO")).contains(PERMISOS_HABILIDADES_JUGADOR);
        assertThat(permisosDe("ADMIN")).doesNotContain(PERMISOS_HABILIDADES_JUGADOR);
    }

    @Test
    void adminYAdministradorDeportivoAsignanEquiposAGrupos() throws Exception {
        seedDatabase.run();

        assertThat(permisosDe("ADMINISTRADOR DEPORTIVO")).contains(PERMISOS_GRUPOS_EQUIPOS);
        assertThat(permisosDe("ADMIN")).contains(PERMISOS_GRUPOS_EQUIPOS);
    }

    @Test
    void cualquierUsuarioRegistradoPuedeVolverseAficionado() throws Exception {
        seedDatabase.run();

        assertThat(permisosDe("USUARIO INICIAL")).contains(PERMISOS_AFICIONADO);
        assertThat(permisosDe("USUARIO INICIAL")).doesNotContain(PERMISOS_AFICIONADOS_DE_EQUIPO);
        assertThat(permisosDe("ADMINISTRADOR DEPORTIVO")).contains(PERMISOS_AFICIONADOS_DE_EQUIPO);
    }

    @Test
    void soloAdministradorDeportivoGestionaMetodosPagoDeAficionados() throws Exception {
        seedDatabase.run();

        assertThat(permisosDe("ADMINISTRADOR DEPORTIVO")).contains(PERMISOS_METODOS_PAGO_ADMIN);
        assertThat(permisosDe("USUARIO INICIAL"))
                .contains(PERMISOS_AFICIONADO)
                .doesNotContain(PERMISOS_METODOS_PAGO_ADMIN);
        assertThat(permisosDe("ADMIN"))
                .doesNotContain(PERMISOS_AFICIONADO)
                .doesNotContain(PERMISOS_METODOS_PAGO_ADMIN);
    }

    @Test
    void soloAdministradorDeportivoGestionaBoletosYApuestas() throws Exception {
        seedDatabase.run();

        assertThat(permisosDe("ADMINISTRADOR DEPORTIVO")).contains(PERMISOS_BOLETOS_APUESTAS);
        assertThat(permisosDe("USUARIO INICIAL")).doesNotContain(PERMISOS_BOLETOS_APUESTAS);
        assertThat(permisosDe("ADMIN")).doesNotContain(PERMISOS_BOLETOS_APUESTAS);
    }

    @Test
    void soloUsuarioInicialEligePerfilYChatea() throws Exception {
        seedDatabase.run();
        seedDatabase.run();

        assertThat(permisosDe("USUARIO INICIAL")).contains(PERMISOS_PERFIL_CHAT);
        assertThat(permisosDe("ADMIN")).doesNotContainAnyElementsOf(Set.of(PERMISOS_PERFIL_CHAT));
        assertThat(permisosDe("ADMINISTRADOR DEPORTIVO"))
                .doesNotContainAnyElementsOf(Set.of(PERMISOS_PERFIL_CHAT));
        assertThat(permisosDe("CONSULTOR")).doesNotContainAnyElementsOf(Set.of(PERMISOS_PERFIL_CHAT));
    }

    private Set<String> permisosDe(String rol) {
        Role role = roleRepository.findByNameIgnoreCase(rol).orElseThrow();
        return rolePermissionRepository.findAllByRoleId(role.getId()).stream()
                .map(rp -> rp.getPermission().getMethod() + " " + rp.getPermission().getUrl())
                .collect(Collectors.toSet());
    }
}
