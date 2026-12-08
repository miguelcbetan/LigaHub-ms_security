package com.uc.ms_security.config;

import com.uc.ms_security.entity.Permission;
import com.uc.ms_security.entity.Role;
import com.uc.ms_security.entity.RolePermission;
import com.uc.ms_security.entity.User;
import com.uc.ms_security.entity.UserRole;
import com.uc.ms_security.repository.PermissionRepository;
import com.uc.ms_security.repository.RolePermissionRepository;
import com.uc.ms_security.repository.RoleRepository;
import com.uc.ms_security.repository.UserRepository;
import com.uc.ms_security.repository.UserRoleRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.password.PasswordEncoder;

@Configuration
@RequiredArgsConstructor
public class DatabaseSeeder {

    private static final PermissionSeed[] ADMIN_PERMISSIONS = {
            new PermissionSeed("GET", "/api/users", "User"),
            new PermissionSeed("POST", "/api/users", "User"),
            new PermissionSeed("GET", "/api/users/{id}", "User"),
            new PermissionSeed("PUT", "/api/users/{id}", "User"),
            new PermissionSeed("DELETE", "/api/users/{id}", "User"),
            new PermissionSeed("PUT", "/api/users/{id}/status", "User"),
            new PermissionSeed("GET", "/api/users/{id}/profile", "Profile"),
            new PermissionSeed("GET", "/api/users/{id}/detail-with-sessions", "User"),
            new PermissionSeed("GET", "/api/users/{id}/detail-with-roles", "User"),
            new PermissionSeed("POST", "/api/users/{id}/profile", "Profile"),
            new PermissionSeed("PUT", "/api/users/{id}/profile", "Profile"),
            new PermissionSeed("DELETE", "/api/users/{id}/profile", "Profile"),
            new PermissionSeed("GET", "/api/profile/me", "Profile"),
            new PermissionSeed("PUT", "/api/profile/me", "Profile"),
            new PermissionSeed("GET", "/api/roles", "Role"),
            new PermissionSeed("POST", "/api/roles", "Role"),
            new PermissionSeed("GET", "/api/roles/{id}", "Role"),
            new PermissionSeed("PUT", "/api/roles/{id}", "Role"),
            new PermissionSeed("DELETE", "/api/roles/{id}", "Role"),
            new PermissionSeed("GET", "/api/permissions", "Permission"),
            new PermissionSeed("POST", "/api/permissions", "Permission"),
            new PermissionSeed("GET", "/api/permissions/{id}", "Permission"),
            new PermissionSeed("PUT", "/api/permissions/{id}", "Permission"),
            new PermissionSeed("DELETE", "/api/permissions/{id}", "Permission"),
            new PermissionSeed("GET", "/api/roles/{id}/detail-with-permissions", "Role"),
            new PermissionSeed("GET", "/api/user-roles", "UserRole"),
            new PermissionSeed("POST", "/api/user-roles", "UserRole"),
            new PermissionSeed("GET", "/api/user-roles/users/{id}", "UserRole"),
            new PermissionSeed("GET", "/api/user-roles/roles/{id}", "UserRole"),
            new PermissionSeed("DELETE", "/api/user-roles/{id}/{id}", "UserRole"),
            new PermissionSeed("GET", "/api/role-permissions", "RolePermission"),
            new PermissionSeed("POST", "/api/role-permissions", "RolePermission"),
            new PermissionSeed("GET", "/api/role-permissions/roles/{id}", "RolePermission"),
            new PermissionSeed("GET", "/api/role-permissions/permissions/{id}", "RolePermission"),
            new PermissionSeed("DELETE", "/api/role-permissions/{id}/{id}", "RolePermission"),
            new PermissionSeed("GET", "/api/users/{id}/sessions", "Session"),
            new PermissionSeed("DELETE", "/api/users/{id}/sessions/{id}", "Session"),
            new PermissionSeed("POST", "/torneos", "Torneo"),
            new PermissionSeed("GET", "/torneos", "Torneo"),
            new PermissionSeed("GET", "/torneos/{id}/fases", "Torneo"),
            new PermissionSeed("GET", "/torneos/{id}/desarrollo", "Torneo"),
            new PermissionSeed("GET", "/torneos/{id}", "Torneo"),
            new PermissionSeed("PATCH", "/torneos/{id}", "Torneo"),
            new PermissionSeed("DELETE", "/torneos/{id}", "Torneo"),
            new PermissionSeed("POST", "/fases", "Fase"),
            new PermissionSeed("GET", "/fases", "Fase"),
            new PermissionSeed("GET", "/fases/{id}", "Fase"),
            new PermissionSeed("PATCH", "/fases/{id}", "Fase"),
            new PermissionSeed("DELETE", "/fases/{id}", "Fase"),
            new PermissionSeed("POST", "/inscripciones", "Inscripcion"),
            new PermissionSeed("GET", "/inscripciones/reports/torneo/{torneoId}/count", "Inscripcion"),
            new PermissionSeed("GET", "/inscripciones", "Inscripcion"),
            new PermissionSeed("GET", "/inscripciones/{id}", "Inscripcion"),
            new PermissionSeed("PATCH", "/inscripciones/{id}", "Inscripcion"),
            new PermissionSeed("DELETE", "/inscripciones/{id}", "Inscripcion"),
            new PermissionSeed("POST", "/escenarios-torneo", "EscenarioTorneo"),
            new PermissionSeed("GET", "/escenarios-torneo/reports/torneo/{torneoId}/count", "EscenarioTorneo"),
            new PermissionSeed("GET", "/escenarios-torneo", "EscenarioTorneo"),
            new PermissionSeed("GET", "/escenarios-torneo/torneo/{id}", "EscenarioTorneo"),
            new PermissionSeed("GET", "/escenarios-torneo/escenario/{id}", "EscenarioTorneo"),
            new PermissionSeed("GET", "/escenarios-torneo/{id}", "EscenarioTorneo"),
            new PermissionSeed("PATCH", "/escenarios-torneo/{id}", "EscenarioTorneo"),
            new PermissionSeed("DELETE", "/escenarios-torneo/{id}", "EscenarioTorneo"),
            new PermissionSeed("GET", "/deportes", "Deporte"),
            new PermissionSeed("POST", "/deportes", "Deporte"),
            new PermissionSeed("GET", "/deportes/{id}", "Deporte"),
            new PermissionSeed("PATCH", "/deportes/{id}", "Deporte"),
            new PermissionSeed("DELETE", "/deportes/{id}", "Deporte"),
            new PermissionSeed("GET", "/equipos", "Equipo"),
            new PermissionSeed("GET", "/fases/{id}/equipos", "Fase"),
            new PermissionSeed("POST", "/fases/{id}/equipos", "Fase"),
            new PermissionSeed("DELETE", "/fases/{id}/equipos/{id}", "Fase"),
            new PermissionSeed("GET", "/fases/{id}/partidos", "Fase"),
            // HU-GC-10: catálogo de métodos de pago (CRUD).
            new PermissionSeed("GET", "/metodos-pago", "MetodoPago"),
            new PermissionSeed("POST", "/metodos-pago", "MetodoPago"),
            new PermissionSeed("GET", "/metodos-pago/{id}", "MetodoPago"),
            new PermissionSeed("PATCH", "/metodos-pago/{id}", "MetodoPago"),
            new PermissionSeed("DELETE", "/metodos-pago/{id}", "MetodoPago")
    };

    private static final PermissionSeed[] SPORTS_ADMIN_PERMISSIONS = {
            new PermissionSeed("POST", "/torneos", "Torneo"),
            new PermissionSeed("GET", "/torneos", "Torneo"),
            new PermissionSeed("GET", "/torneos/{id}/fases", "Torneo"),
            new PermissionSeed("GET", "/torneos/{id}/desarrollo", "Torneo"),
            new PermissionSeed("GET", "/torneos/{id}", "Torneo"),
            new PermissionSeed("PATCH", "/torneos/{id}", "Torneo"),
            new PermissionSeed("DELETE", "/torneos/{id}", "Torneo"),
            new PermissionSeed("POST", "/fases", "Fase"),
            new PermissionSeed("GET", "/fases", "Fase"),
            new PermissionSeed("GET", "/fases/{id}", "Fase"),
            new PermissionSeed("PATCH", "/fases/{id}", "Fase"),
            new PermissionSeed("DELETE", "/fases/{id}", "Fase"),
            new PermissionSeed("POST", "/inscripciones", "Inscripcion"),
            new PermissionSeed("GET", "/inscripciones/reports/torneo/{torneoId}/count", "Inscripcion"),
            new PermissionSeed("GET", "/inscripciones", "Inscripcion"),
            new PermissionSeed("GET", "/inscripciones/{id}", "Inscripcion"),
            new PermissionSeed("PATCH", "/inscripciones/{id}", "Inscripcion"),
            new PermissionSeed("DELETE", "/inscripciones/{id}", "Inscripcion"),
            new PermissionSeed("POST", "/escenarios-torneo", "EscenarioTorneo"),
            new PermissionSeed("GET", "/escenarios-torneo/reports/torneo/{torneoId}/count", "EscenarioTorneo"),
            new PermissionSeed("GET", "/escenarios-torneo", "EscenarioTorneo"),
            new PermissionSeed("GET", "/escenarios-torneo/torneo/{id}", "EscenarioTorneo"),
            new PermissionSeed("GET", "/escenarios-torneo/escenario/{id}", "EscenarioTorneo"),
            new PermissionSeed("GET", "/escenarios-torneo/{id}", "EscenarioTorneo"),
            new PermissionSeed("PATCH", "/escenarios-torneo/{id}", "EscenarioTorneo"),
            new PermissionSeed("DELETE", "/escenarios-torneo/{id}", "EscenarioTorneo"),
            new PermissionSeed("GET", "/deportes", "Deporte"),
            new PermissionSeed("POST", "/deportes", "Deporte"),
            new PermissionSeed("GET", "/deportes/{id}", "Deporte"),
            new PermissionSeed("PATCH", "/deportes/{id}", "Deporte"),
            new PermissionSeed("DELETE", "/deportes/{id}", "Deporte"),
            new PermissionSeed("POST", "/equipos", "Equipo"),
            new PermissionSeed("GET", "/equipos", "Equipo"),
            new PermissionSeed("GET", "/equipos/{id}", "Equipo"),
            new PermissionSeed("PATCH", "/equipos/{id}", "Equipo"),
            new PermissionSeed("DELETE", "/equipos/{id}", "Equipo"),
            new PermissionSeed("GET", "/equipos-deportes", "EquipoDeporte"),
            new PermissionSeed("POST", "/equipos-deportes", "EquipoDeporte"),
            new PermissionSeed("DELETE", "/equipos-deportes/{id}", "EquipoDeporte"),
            new PermissionSeed("GET", "/fases/{id}/equipos", "Fase"),
            new PermissionSeed("POST", "/fases/{id}/equipos", "Fase"),
            new PermissionSeed("DELETE", "/fases/{id}/equipos/{id}", "Fase"),
            new PermissionSeed("GET", "/fases/{id}/partidos", "Fase"),
            new PermissionSeed("POST", "/jugadores", "Jugador"),
            new PermissionSeed("GET", "/jugadores", "Jugador"),
            new PermissionSeed("GET", "/jugadores/{id}", "Jugador"),
            new PermissionSeed("GET", "/jugadores/{id}/perfil", "Jugador"),
            new PermissionSeed("PATCH", "/jugadores/{id}", "Jugador"),
            new PermissionSeed("DELETE", "/jugadores/{id}", "Jugador"),
            new PermissionSeed("GET", "/equipo-jugador", "EquipoJugador"),
            new PermissionSeed("POST", "/equipo-jugador", "EquipoJugador"),
            new PermissionSeed("PATCH", "/equipo-jugador/{id}/retiro", "EquipoJugador"),
            new PermissionSeed("POST", "/habilidades", "Habilidad"),
            new PermissionSeed("GET", "/habilidades", "Habilidad"),
            new PermissionSeed("GET", "/habilidades/{id}", "Habilidad"),
            new PermissionSeed("PATCH", "/habilidades/{id}", "Habilidad"),
            new PermissionSeed("DELETE", "/habilidades/{id}", "Habilidad"),
            new PermissionSeed("POST", "/habilidad-jugador", "HabilidadJugador"),
            new PermissionSeed("GET", "/habilidad-jugador", "HabilidadJugador"),
            new PermissionSeed("DELETE", "/habilidad-jugador/{id}", "HabilidadJugador"),
            new PermissionSeed("GET", "/equipos/{id}/aficionados", "AficionadoEquipo"),
            // HU-GC-06: gestión de partidos; los escenarios se listan para asociarlos.
            new PermissionSeed("POST", "/partidos", "Partido"),
            new PermissionSeed("GET", "/partidos", "Partido"),
            new PermissionSeed("GET", "/partidos/{id}", "Partido"),
            new PermissionSeed("PATCH", "/partidos/{id}", "Partido"),
            new PermissionSeed("DELETE", "/partidos/{id}", "Partido"),
            // Gestión de pelotas y su asignación a partidos.
            new PermissionSeed("POST", "/pelotas", "Pelota"),
            new PermissionSeed("GET", "/pelotas", "Pelota"),
            new PermissionSeed("GET", "/pelotas/{id}", "Pelota"),
            new PermissionSeed("PATCH", "/pelotas/{id}", "Pelota"),
            new PermissionSeed("DELETE", "/pelotas/{id}", "Pelota"),
            new PermissionSeed("GET", "/partidos/{id}/pelotas", "Partido"),
            new PermissionSeed("POST", "/partidos/{id}/pelotas", "Partido"),
            new PermissionSeed("DELETE", "/partidos/{id}/pelotas/{id}", "Partido"),
            // HU-GC-07: goles (anotaciones) de los partidos.
            new PermissionSeed("POST", "/anotaciones", "Anotacion"),
            new PermissionSeed("GET", "/anotaciones", "Anotacion"),
            new PermissionSeed("GET", "/anotaciones/{id}", "Anotacion"),
            new PermissionSeed("PATCH", "/anotaciones/{id}", "Anotacion"),
            new PermissionSeed("DELETE", "/anotaciones/{id}", "Anotacion"),
            new PermissionSeed("GET", "/escenarios", "Escenario"),
            // HU-A: gestión de escenarios y de sus localidades.
            new PermissionSeed("POST", "/escenarios", "Escenario"),
            new PermissionSeed("GET", "/escenarios/{id}", "Escenario"),
            new PermissionSeed("PATCH", "/escenarios/{id}", "Escenario"),
            new PermissionSeed("DELETE", "/escenarios/{id}", "Escenario"),
            new PermissionSeed("GET", "/localidades", "Localidad"),
            new PermissionSeed("POST", "/localidades", "Localidad"),
            new PermissionSeed("GET", "/localidades/{id}", "Localidad"),
            new PermissionSeed("PATCH", "/localidades/{id}", "Localidad"),
            new PermissionSeed("DELETE", "/localidades/{id}", "Localidad"),
            // HU-B: gestión de métodos de pago de aficionados.
            new PermissionSeed("GET", "/metodos-pago-aficionado", "MetodoPagoAficionado"),
            new PermissionSeed("POST", "/metodos-pago-aficionado", "MetodoPagoAficionado"),
            new PermissionSeed("GET", "/metodos-pago-aficionado/{id}", "MetodoPagoAficionado"),
            new PermissionSeed("PATCH", "/metodos-pago-aficionado/{id}", "MetodoPagoAficionado"),
            new PermissionSeed("DELETE", "/metodos-pago-aficionado/{id}", "MetodoPagoAficionado"),
            // HU-GC-10: catálogo de métodos de pago (CRUD).
            new PermissionSeed("GET", "/metodos-pago", "MetodoPago"),
            new PermissionSeed("POST", "/metodos-pago", "MetodoPago"),
            new PermissionSeed("GET", "/metodos-pago/{id}", "MetodoPago"),
            new PermissionSeed("PATCH", "/metodos-pago/{id}", "MetodoPago"),
            new PermissionSeed("DELETE", "/metodos-pago/{id}", "MetodoPago"),
            new PermissionSeed("GET", "/aficionados", "Aficionado"),
            // HU-C: gestión de boletos.
            new PermissionSeed("GET", "/boletas", "Boleta"),
            new PermissionSeed("POST", "/boletas", "Boleta"),
            new PermissionSeed("GET", "/boletas/{id}", "Boleta"),
            new PermissionSeed("PATCH", "/boletas/{id}", "Boleta"),
            new PermissionSeed("DELETE", "/boletas/{id}", "Boleta"),
            // HU-GC-11: consulta de apuestas (no se crean, editan ni borran a mano),
            // apertura de apuestas por partido con sus cuotas y reintento de liquidación.
            new PermissionSeed("GET", "/apuestas", "Apuesta"),
            new PermissionSeed("GET", "/apuestas/{id}", "Apuesta"),
            new PermissionSeed("GET", "/partidos/{id}/apuestas", "Apuesta"),
            new PermissionSeed("PATCH", "/partidos/{id}/apuestas", "Apuesta"),
            new PermissionSeed("POST", "/partidos/{id}/apuestas/liquidacion", "Apuesta"),
            new PermissionSeed("GET", "/api/users", "User"),
            new PermissionSeed("GET", "/api/users/{id}", "User")
    };

    /**
     * HU-GE-05: cualquier usuario registrado puede volverse aficionado y elegir sus
     * equipos.
     */
    private static final PermissionSeed[] AFICIONADO_PERMISSIONS = {
            new PermissionSeed("GET", "/aficionados/me", "Aficionado"),
            new PermissionSeed("POST", "/aficionados/me", "Aficionado"),
            new PermissionSeed("GET", "/aficionados/me/equipos-disponibles", "Aficionado"),
            new PermissionSeed("POST", "/aficionados/me/equipos", "Aficionado"),
            new PermissionSeed("POST", "/aficionados/me/vinculacion/solicitudes", "Aficionado"),
            new PermissionSeed("POST", "/aficionados/me/vinculacion/confirmaciones", "Aficionado"),
            new PermissionSeed("DELETE", "/aficionados/me/equipos/{id}", "Aficionado"),
            new PermissionSeed("GET", "/aficionados/me/metodos-pago", "Aficionado"),
            new PermissionSeed("POST", "/aficionados/me/metodos-pago", "Aficionado"),
            new PermissionSeed("PATCH", "/aficionados/me/metodos-pago/{id}", "Aficionado"),
            new PermissionSeed("DELETE", "/aficionados/me/metodos-pago/{id}", "Aficionado"),
            new PermissionSeed("GET", "/aficionados/me/metodos-pago-disponibles", "Aficionado"),
            // HU-C: compra de boletos y apuestas a nombre propio.
            new PermissionSeed("GET", "/aficionados/me/partidos-disponibles", "Aficionado"),
            new PermissionSeed("GET", "/aficionados/me/boletas", "Aficionado"),
            new PermissionSeed("POST", "/aficionados/me/boletas", "Aficionado"),
            // HU-GE-04: estado del pago de la boleta en ePayco.
            new PermissionSeed("GET", "/aficionados/me/pagos/{id}", "Aficionado"),
            // HU-GC-11: apostar, consultar, cancelar y ver el resumen de sus apuestas.
            new PermissionSeed("GET", "/aficionados/me/partidos-apostables", "Aficionado"),
            new PermissionSeed("GET", "/aficionados/me/apuestas", "Aficionado"),
            new PermissionSeed("POST", "/aficionados/me/apuestas", "Aficionado"),
            new PermissionSeed("DELETE", "/aficionados/me/apuestas/{id}", "Aficionado"),
            new PermissionSeed("GET", "/aficionados/me/apuestas/resumen", "Aficionado")
    };

    /**
     * HU-GH-01: elegir perfil (hincha o jugador), completar el perfil de jugador
     * y chatear con otros hinchas o jugadores. Solo USUARIO INICIAL (decisión D-5).
     */
    private static final PermissionSeed[] PERFIL_CHAT_PERMISSIONS = {
            new PermissionSeed("GET", "/perfiles/me", "Perfil"),
            new PermissionSeed("GET", "/jugadores/me", "Jugador"),
            new PermissionSeed("POST", "/jugadores/me", "Jugador"),
            new PermissionSeed("GET", "/chat/conversaciones", "Chat"),
            new PermissionSeed("POST", "/chat/conversaciones", "Chat"),
            new PermissionSeed("GET", "/chat/conversaciones/{id}/mensajes", "Chat"),
            new PermissionSeed("POST", "/chat/conversaciones/{id}/mensajes", "Chat"),
            new PermissionSeed("POST", "/api/internal/users/lookup", "User"),
            // CA-18: saber si el destinatario de una conversación sigue disponible.
            new PermissionSeed("POST", "/api/internal/users/status", "User")
    };

    private static final PermissionSeed[] SPATIAL_TRACKING_READ_PERMISSIONS = {
            new PermissionSeed("GET", "/posiciones-espaciales", "PosicionEspacial"),
            new PermissionSeed("GET", "/posiciones-espaciales/partido/{id}", "PosicionEspacial"),
            new PermissionSeed("GET", "/posiciones-espaciales/partido/{id}/seguimiento", "PosicionEspacial")
    };

    private static final PermissionSeed[] SPATIAL_TRACKING_ADMIN_PERMISSIONS = {
            new PermissionSeed("POST", "/posiciones-espaciales/partido/{id}/seguimiento", "PosicionEspacial"),
            new PermissionSeed("DELETE", "/posiciones-espaciales/partido/{id}/seguimiento", "PosicionEspacial"),
            new PermissionSeed("POST", "/posiciones-espaciales", "PosicionEspacial")
    };

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final PermissionRepository permissionRepository;
    private final UserRoleRepository userRoleRepository;
    private final RolePermissionRepository rolePermissionRepository;
    private final PasswordEncoder passwordEncoder;

    @Bean
    CommandLineRunner seedDatabase() {
        return arguments -> {
            Role adminRole = findOrCreateRole("ADMIN", "Administrador");
            Role consultantRole = findOrCreateRole(
                    "CONSULTOR",
                    "Consulta de usuarios");

            Role initialRole = findOrCreateRole(
                    "USUARIO INICIAL",
                    "Rol inicial para usuarios registrados");
            Role sportsAdminRole = findOrCreateRole(
                    "ADMINISTRADOR DEPORTIVO",
                    "Gestión de torneos y competencias deportivas");

            User adminUser = findOrCreateUser();
            assignRole(adminUser, adminRole);

            for (PermissionSeed seed : ADMIN_PERMISSIONS) {
                Permission permission = findOrCreatePermission(seed);
                assignPermission(adminRole, permission);
            }

            for (PermissionSeed seed : SPORTS_ADMIN_PERMISSIONS) {
                assignPermission(sportsAdminRole, findOrCreatePermission(seed));
            }

            Permission listUsers = findOrCreatePermission(
                    new PermissionSeed("GET", "/api/users", "User"));
            Permission getUser = findOrCreatePermission(
                    new PermissionSeed("GET", "/api/users/{id}", "User"));
            assignPermission(consultantRole, listUsers);
            assignPermission(consultantRole, getUser);

            assignPermission(initialRole, findOrCreatePermission(
                    new PermissionSeed("GET", "/api/profile/me", "Profile")));
            assignPermission(initialRole, findOrCreatePermission(
                    new PermissionSeed("PUT", "/api/profile/me", "Profile")));

            for (PermissionSeed seed : AFICIONADO_PERMISSIONS) {
                assignPermission(initialRole, findOrCreatePermission(seed));
            }

            for (PermissionSeed seed : PERFIL_CHAT_PERMISSIONS) {
                assignPermission(initialRole, findOrCreatePermission(seed));
            }

            for (PermissionSeed seed : SPATIAL_TRACKING_READ_PERMISSIONS) {
                Permission permission = findOrCreatePermission(seed);
                assignPermission(adminRole, permission);
                assignPermission(sportsAdminRole, permission);
                assignPermission(initialRole, permission);
            }

            for (PermissionSeed seed : SPATIAL_TRACKING_ADMIN_PERMISSIONS) {
                assignPermission(sportsAdminRole, findOrCreatePermission(seed));
            }
        };
    }

    private Role findOrCreateRole(String name, String description) {
        return roleRepository.findByNameIgnoreCase(name)
                .orElseGet(() -> {
                    Role role = new Role();
                    role.setName(name);
                    role.setDescription(description);
                    return roleRepository.save(role);
                });
    }

    private User findOrCreateUser() {
        return userRepository.findByEmail("admin@uc.edu.co")
                .orElseGet(() -> {
                    User user = new User();
                    user.setName("Administrador");
                    user.setEmail("admin@uc.edu.co");
                    user.setPassword(passwordEncoder.encode("Admin123!"));
                    return userRepository.save(user);
                });
    }

    private Permission findOrCreatePermission(PermissionSeed seed) {
        Permission permission = permissionRepository.findByUrlAndMethod(seed.url(), seed.method())
                .orElseGet(() -> {
                    Permission created = new Permission();
                    created.setUrl(seed.url());
                    created.setMethod(seed.method());
                    created.setModel(seed.model());
                    return permissionRepository.save(created);
                });
        if (permission.getModel() == null || permission.getModel().isBlank()) {
            permission.setModel(seed.model());
            permission = permissionRepository.save(permission);
        }
        return permission;
    }

    private void assignRole(User user, Role role) {
        if (!userRoleRepository.existsByUserIdAndRoleId(
                user.getId(),
                role.getId())) {
            UserRole userRole = new UserRole();
            userRole.setUser(user);
            userRole.setRole(role);
            userRoleRepository.save(userRole);
        }
    }

    private void assignPermission(Role role, Permission permission) {
        if (!rolePermissionRepository.existsByRoleIdAndPermissionId(
                role.getId(),
                permission.getId())) {
            RolePermission rolePermission = new RolePermission();
            rolePermission.setRole(role);
            rolePermission.setPermission(permission);
            rolePermissionRepository.save(rolePermission);
        }
    }

    private record PermissionSeed(String method, String url, String model) {
    }
}
