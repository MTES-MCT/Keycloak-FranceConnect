package fr.insee.keycloak.providers.franceconnect;

import fr.insee.keycloak.providers.common.AbstractBaseProviderConfig;
import org.keycloak.models.ClientModel;
import org.keycloak.models.IdentityProviderMapperModel;
import org.keycloak.models.IdentityProviderModel;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;

import static fr.insee.keycloak.providers.common.Utils.createHardcodedAttributeMapper;
import static fr.insee.keycloak.providers.common.Utils.createUserAttributeMapper;
import static fr.insee.keycloak.providers.franceconnect.FranceConnectIdentityProviderFactory.DEFAULT_FC_ENVIRONMENT;

final class FranceConnectIdentityProviderConfig extends AbstractBaseProviderConfig {

  static final String ON_DEMAND_CLIENT_SCOPE_PROPERTY_NAME = "fc_on_demand_client_scope";
  static final String ON_DEMAND_SCOPES_PROPERTY_NAME = "fc_on_demand_scopes";

  List<IdentityProviderMapperModel> fcProviderMapper = new ArrayList<>();

  FranceConnectIdentityProviderConfig(IdentityProviderModel identityProviderModel) {
    super(identityProviderModel);
    fcProviderMapper.add(createUserAttributeMapper(identityProviderModel.getProviderId(), "lastName", "family_name", "lastName"));
    fcProviderMapper.add(createUserAttributeMapper(identityProviderModel.getProviderId(), "firstName", "given_name", "firstName"));
    fcProviderMapper.add(createUserAttributeMapper(identityProviderModel.getProviderId(), "email", "email", "email"));
    fcProviderMapper.add(createHardcodedAttributeMapper(identityProviderModel.getProviderId(), "provider", "provider", "FC"));
  }

  FranceConnectIdentityProviderConfig() {
    super();
  }

  /**
   * Returns the default scopes plus the on-demand ones when the client requested the Keycloak client
   * scope that triggers them, or empty when only the default scopes apply.
   *
   * <p>The client scope must be attached to the client as optional. Keycloak does not check the
   * requested scopes on every flow: the device authorization flow accepts any value.
   */
  Optional<String> getScopesWithOnDemandOnes(String requestedScopes, ClientModel client) {
    var clientScope = getConfig().get(ON_DEMAND_CLIENT_SCOPE_PROPERTY_NAME);
    var onDemandScopes = splitScopes(getConfig().get(ON_DEMAND_SCOPES_PROPERTY_NAME));

    if (clientScope == null
        || onDemandScopes.isEmpty()
        || !splitScopes(requestedScopes).contains(clientScope.trim())
        || !client.getClientScopes(false).containsKey(clientScope.trim())) {
      return Optional.empty();
    }

    var scopes = new LinkedHashSet<>(splitScopes(getDefaultScope()));
    scopes.addAll(onDemandScopes);
    return Optional.of(String.join(" ", scopes));
  }

  private static List<String> splitScopes(String scopes) {
    return scopes == null || scopes.isBlank() ? List.of() : List.of(scopes.trim().split("\\s+"));
  }

  @Override
  protected String getEnvironmentProperty(String key) {
    var franceConnectEnvironment =
        FCEnvironment.getOrDefault(
            getConfig().get(FCEnvironment.ENVIRONMENT_PROPERTY_NAME), DEFAULT_FC_ENVIRONMENT);

    return franceConnectEnvironment.getProperty(key);
  }

  @Override
  protected List<IdentityProviderMapperModel> getDefaultMappers() {
    return this.fcProviderMapper;
  }
}
