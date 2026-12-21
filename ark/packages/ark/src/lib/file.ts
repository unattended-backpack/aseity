// Saving a file where the holder chooses.

type SavePicker = (options: { suggestedName: string; types: { description: string; accept: Record<string, string[]> }[] }) => Promise<FileSystemFileHandle>

/**
 * Saves `text` as `name`, where the holder chooses: true once it is written, false if they closed the window, or
 * 'blocked' if the browser opens no window without a fresh press. A browser without such a window (Firefox) downloads
 * the file, and tells nothing of it after: there, downloading it is saving it.
 */
export async function saveFile(name: string, text: string): Promise<boolean | 'blocked'> {
  const pick = (window as { showSaveFilePicker?: SavePicker }).showSaveFilePicker
  if (!pick) {
    const url = URL.createObjectURL(new Blob([text], { type: 'application/json' }))
    const link = document.createElement('a')
    link.href = url
    link.download = name
    link.click()
    setTimeout(() => URL.revokeObjectURL(url), 60_000)
    return true
  }
  let file: FileSystemFileHandle
  try {
    file = await pick.call(window, { suggestedName: name, types: [{ description: 'Backup', accept: { 'application/json': ['.json'] } }] })
  } catch (error) {
    if (error instanceof DOMException && error.name === 'AbortError') return false
    if (error instanceof DOMException && (error.name === 'SecurityError' || error.name === 'NotAllowedError')) return 'blocked'
    throw error
  }
  const out = await file.createWritable()
  await out.write(text)
  await out.close()
  return true
}
