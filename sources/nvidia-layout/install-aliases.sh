alias_driver_path() {
    local package="$1" payload="$2" canonical="$3"

    install -d "$(dirname "${nvidia_buildroot}${canonical}")"
    ln -rs "${nvidia_buildroot}${nvidia_current}/${payload}" "${nvidia_buildroot}${canonical}"
    printf '%s\n' "${canonical}" >> "${nvidia_alias_lists}/${package}.files"
}
