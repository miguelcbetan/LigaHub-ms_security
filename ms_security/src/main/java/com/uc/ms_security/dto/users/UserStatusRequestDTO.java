package com.uc.ms_security.dto.users;

import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import lombok.Data;

import java.util.List;

/** HU-GH-01 (CA-18): cuentas cuyo estado se consulta desde ms_business. */
@Data
public class UserStatusRequestDTO {

    @NotEmpty(message = "Indica al menos un usuario")
    @Size(max = 100, message = "No se pueden consultar más de 100 usuarios a la vez")
    private List<@NotNull(message = "El identificador no puede ser nulo") Long> ids;
}
