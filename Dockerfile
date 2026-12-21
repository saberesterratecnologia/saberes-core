# Build and run Saberes.Autogestion (.NET 10). No keys are baked in: LegacyAuth settings come from the environment.
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY SaberesCore.slnx ./
COPY src/Saberes.Autogestion/Saberes.Autogestion.csproj src/Saberes.Autogestion/
COPY tests/Saberes.Autogestion.Tests/Saberes.Autogestion.Tests.csproj tests/Saberes.Autogestion.Tests/
RUN dotnet restore SaberesCore.slnx
COPY src/ src/
COPY tests/ tests/
RUN dotnet test SaberesCore.slnx --no-restore \
 && dotnet publish src/Saberes.Autogestion/Saberes.Autogestion.csproj -c Release --no-restore -o /app

FROM mcr.microsoft.com/dotnet/aspnet:10.0
WORKDIR /app
COPY --from=build /app ./
ENV ASPNETCORE_HTTP_PORTS=8080
EXPOSE 8080
USER $APP_UID
ENTRYPOINT ["dotnet", "Saberes.Autogestion.dll"]
