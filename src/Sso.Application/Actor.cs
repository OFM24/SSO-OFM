using Sso.Domain;

namespace Sso.Application;

/// <summary>Quién hace un cambio de administración y desde dónde. Lo crea la web a partir de la sesión: así no se puede auditar a medias.</summary>
public record Actor(Guid Guid, ContextoAcceso Contexto);
