if(NOT TARGET easyinject_installer_window)
    add_library(easyinject_installer_window INTERFACE)
    target_link_libraries(easyinject_installer_window INTERFACE Comctl32 Dwmapi Gdi32 Gdiplus Shell32 User32 Usp10)
endif()

# A resource file of its own, because other builds replace the ones of the programs. The windows use Segoe UI without it.
function(easyinject_embed_fonts target)
    get_filename_component(FONT_DIR "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../fonts" ABSOLUTE)
    set(fonts "${CMAKE_CURRENT_BINARY_DIR}/installer_fonts.rc")
    configure_file("${CMAKE_CURRENT_FUNCTION_LIST_DIR}/installer_fonts.rc.in" "${fonts}" @ONLY)
    target_sources(${target} PRIVATE "${fonts}")
endfunction()
