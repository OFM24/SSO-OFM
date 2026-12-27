# Los otros dos repositorios que necesita, fijados a un commit: cámbialo aquí para actualizarlos.
# Para usar copias locales: docker build --build-context artifacrsql=../ArtifacrSQL-OFM --build-context appconfig=../AppConfig-OFM .
FROM scratch AS artifacrsql
ADD https://github.com/OFM24/ArtifacrSQL-OFM.git#ef6bb3e13fb84ad65bc5c458bfbff5945efda8f2 /

FROM scratch AS appconfig
ADD https://github.com/OFM24/AppConfig-OFM.git#7075f646c9b3c4c8a6cae4292af741520e4ca3c0 /

FROM mcr.microsoft.com/dotnet/sdk:9.0 AS compilacion
WORKDIR /repo
COPY --from=artifacrsql / ArtifacrSQL-OFM/
COPY --from=appconfig / AppConfig-OFM/
COPY . SSO-OFM/
RUN dotnet publish SSO-OFM/src/Sso.Api -c Release -o /app

FROM mcr.microsoft.com/dotnet/aspnet:9.0
WORKDIR /app
COPY --from=compilacion /app .
USER $APP_UID
EXPOSE 8080
ENTRYPOINT ["dotnet", "Sso.Api.dll"]
